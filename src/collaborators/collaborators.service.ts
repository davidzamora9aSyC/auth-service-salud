import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash, randomBytes } from 'node:crypto';
import {
  AccountRole, AccountStatus, CollaboratorInvite, CollaboratorInviteDeliveryStatus, CollaboratorStatus, InviteStatus, Prisma,
} from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { NotificationsService } from '../notifications/notifications.service';
import { CreateCollaboratorInviteDto } from './dto/create-collaborator-invite.dto';
import { UpdateCollaboratorDto } from './dto/update-collaborator.dto';
import { PERMISSIONS_CATALOG } from './permissions.catalog';
import { lockCollaboratorInviteRecipient } from './lock-collaborator-invite';

const DEFAULT_INVITE_TTL_MINUTES = 60 * 24 * 7;
const DELIVERY_LEASE_MS = 60_000;
const INVITES_PAGE_SIZE = 10;

@Injectable()
export class CollaboratorsService implements OnModuleInit {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService,
    private readonly notifications: NotificationsService,
  ) {}

  async onModuleInit() {
    await this.syncPermissionsCatalog();
  }

  async createInvite(dto: CreateCollaboratorInviteDto, doctorId: string, inviterAccountId: string) {
    const normalizedEmail = dto.email.trim().toLowerCase();
    const normalizedPhone = dto.phoneNumber
      ? this.normalizePhoneNumber(dto.phoneNumber)
      : null;

    const permissions = await this.resolvePermissions(dto.permissions);
    const agendaIds = dto.agendaIds ?? [];
    await this.validateAgendas(doctorId, agendaIds);
    const token = this.generateToken();
    const tokenHash = this.hashToken(token);
    const expiresAt = new Date(
      Date.now() +
        (dto.expiresInMinutes ?? DEFAULT_INVITE_TTL_MINUTES) * 60 * 1000,
    );

    const invite = await this.prisma.$transaction(async (tx) => {
      await lockCollaboratorInviteRecipient(tx, doctorId, normalizedEmail);
      await this.validateRecipient(tx, normalizedEmail);
      const now = new Date();
      const pending = await tx.collaboratorInvite.findFirst({
        where: { doctorId, email: normalizedEmail, status: InviteStatus.PENDING, expiresAt: { gt: now } },
        select: { id: true },
      });
      if (pending) {
        throw new ConflictException('Ya hay una invitación pendiente para este correo. Puedes gestionarla en Invitaciones.');
      }
      return tx.collaboratorInvite.create({
        data: {
          doctorId,
          email: normalizedEmail,
          phoneNumber: normalizedPhone,
          tokenHash,
          expiresAt,
          inviterAccountId,
          deliveryStatus: CollaboratorInviteDeliveryStatus.SENDING,
          lastDeliveryAttemptAt: now,
          permissions: {
            create: permissions.map(({ id }) => ({ permissionId: id })),
          },
          agendas: {
            create: agendaIds.map((agendaId) => ({ agendaId })),
          },
        },
      });
    });

    return this.deliverInvite(invite, token);
  }

  async listInvites(doctorId: string, page: number) {
    if (page < 1 || page > 100001) {
      throw new BadRequestException('Página de invitaciones inválida');
    }
    const where = { doctorId };
    const [items, total] = await this.prisma.$transaction([
      this.prisma.collaboratorInvite.findMany({
        where,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        skip: (page - 1) * INVITES_PAGE_SIZE,
        take: INVITES_PAGE_SIZE,
      }),
      this.prisma.collaboratorInvite.count({ where }),
    ]);
    return { items: items.map((invite) => this.formatInviteSummary(invite)), total, pageSize: INVITES_PAGE_SIZE };
  }

  async resendInvite(doctorId: string, id: string) {
    const token = this.generateToken();
    const tokenHash = this.hashToken(token);
    const refreshed = await this.prisma.$transaction(async (tx) => {
      const invite = await this.lockInvite(tx, doctorId, id);
      const now = new Date();
      if (invite.status !== InviteStatus.PENDING && invite.status !== InviteStatus.EXPIRED) {
        throw new ConflictException('Esta invitación ya no se puede reenviar');
      }
      if (this.isSending(invite, now)) {
        throw new ConflictException('El correo todavía se está enviando');
      }
      await this.validateRecipient(tx, invite.email);
      const otherInvites = { doctorId, email: invite.email, status: InviteStatus.PENDING, id: { not: id } };
      const otherPending = await tx.collaboratorInvite.findFirst({
        where: {
          ...otherInvites,
          expiresAt: { gt: now },
          OR: [
            { createdAt: { gt: invite.createdAt } },
            { createdAt: invite.createdAt, id: { gt: id } },
          ],
        },
        select: { id: true },
      });
      if (otherPending) {
        throw new ConflictException('Ya existe una invitación más reciente para este correo');
      }
      const updated = await tx.collaboratorInvite.updateMany({
        where: { id, doctorId, status: invite.status, tokenHash: invite.tokenHash },
        data: {
          status: InviteStatus.PENDING,
          tokenHash,
          expiresAt: new Date(now.getTime() + DEFAULT_INVITE_TTL_MINUTES * 60_000),
          deliveryStatus: CollaboratorInviteDeliveryStatus.SENDING,
          lastDeliveryAttemptAt: now,
        },
      });
      if (!updated.count) throw new ConflictException('La invitación cambió de estado');
      await tx.collaboratorInvite.updateMany({
        where: otherInvites,
        data: { status: InviteStatus.REVOKED },
      });
      return tx.collaboratorInvite.findUniqueOrThrow({ where: { id } });
    });
    return this.deliverInvite(refreshed, token);
  }

  async revokeInvite(doctorId: string, id: string) {
    return this.prisma.$transaction(async (tx) => {
      const invite = await this.lockInvite(tx, doctorId, id);
      const now = new Date();
      if (invite.status !== InviteStatus.PENDING || invite.expiresAt <= now || this.isSending(invite, now)) {
        throw new ConflictException('Esta invitación no se puede revocar en su estado actual');
      }
      const revoked = await tx.collaboratorInvite.updateMany({
        where: { id, doctorId, status: InviteStatus.PENDING },
        data: { status: InviteStatus.REVOKED },
      });
      if (!revoked.count) throw new ConflictException('La invitación cambió de estado');
      return { id, status: InviteStatus.REVOKED };
    });
  }

  async getInviteByToken(token: string) {
    const invite = await this.findInviteByToken(token);
    if (invite.status !== InviteStatus.PENDING) {
      throw new BadRequestException('La invitacion no esta disponible');
    }
    if (invite.expiresAt <= new Date()) {
      await this.prisma.collaboratorInvite.updateMany({
        where: { id: invite.id, tokenHash: invite.tokenHash, status: InviteStatus.PENDING },
        data: { status: InviteStatus.EXPIRED },
      });
      throw new BadRequestException('La invitacion ha expirado');
    }
    return this.formatInvite(invite);
  }

  async listCollaborators(doctorId: string) {
    const collaborators = await this.prisma.collaborator.findMany({
      where: { doctorId },
      include: {
        account: true,
        permissions: { include: { permission: true } },
        agendas: true,
      },
      orderBy: { createdAt: 'desc' },
    });
    return collaborators.map((collaborator) => ({
      id: collaborator.id,
      accountId: collaborator.accountId,
      doctorId: collaborator.doctorId,
      status: collaborator.status,
      firstName: collaborator.firstName,
      lastName: collaborator.lastName,
      email: collaborator.account.email,
      phoneNumber: collaborator.account.phoneNumber,
      permissions: collaborator.permissions.map((entry) => entry.permission.key),
      agendaIds: collaborator.agendas.map((agenda) => agenda.agendaId),
      createdAt: collaborator.createdAt,
      updatedAt: collaborator.updatedAt,
    }));
  }

  async updateCollaborator(doctorId: string, id: string, dto: UpdateCollaboratorDto) {
    const collaborator = await this.prisma.collaborator.findFirst({
      where: { id, doctorId },
      select: { id: true },
    });
    if (!collaborator) {
      throw new NotFoundException('Colaborador no encontrado');
    }

    const permissions = dto.permissions
      ? await this.resolvePermissions(dto.permissions)
      : null;
    const agendaIds = dto.agendaIds ?? null;
    await this.validateAgendas(doctorId, agendaIds ?? []);

    const updated = await this.prisma.$transaction(async (tx) => {
      const updatedCollaborator = await tx.collaborator.update({
        where: { id, doctorId },
        data: {
          status: dto.status ?? undefined,
        },
      });
      if (permissions) {
        await tx.collaboratorPermission.deleteMany({
          where: { collaboratorId: id },
        });
        if (permissions.length > 0) {
          await tx.collaboratorPermission.createMany({
            data: permissions.map((permission) => ({
              collaboratorId: id,
              permissionId: permission.id,
            })),
          });
        }
      }
      if (agendaIds) {
        await tx.collaboratorAgenda.deleteMany({
          where: { collaboratorId: id },
        });
        if (agendaIds.length > 0) {
          await tx.collaboratorAgenda.createMany({
            data: agendaIds.map((agendaId) => ({
              collaboratorId: id,
              agendaId,
            })),
          });
        }
      }
      return updatedCollaborator;
    });

    return {
      id: updated.id,
      status: updated.status,
    };
  }

  async disableCollaborator(doctorId: string, id: string) {
    const disabled = await this.prisma.collaborator.updateMany({
      where: { id, doctorId },
      data: { status: CollaboratorStatus.DISABLED },
    });
    if (!disabled.count) {
      throw new NotFoundException('Colaborador no encontrado');
    }
    return { id, status: CollaboratorStatus.DISABLED };
  }

  private async deliverInvite(invite: CollaboratorInvite, token: string) {
    let deliveryStatus: CollaboratorInviteDeliveryStatus = CollaboratorInviteDeliveryStatus.SENT;
    try {
      await this.notifications.sendCollaboratorInviteEmail({
        email: invite.email,
        inviteId: invite.id,
        token,
      });
    } catch {
      deliveryStatus = CollaboratorInviteDeliveryStatus.UNCONFIRMED;
    }

    await this.prisma.collaboratorInvite.updateMany({
      where: { id: invite.id, tokenHash: invite.tokenHash },
      data: { deliveryStatus },
    });
    if (deliveryStatus === CollaboratorInviteDeliveryStatus.UNCONFIRMED) {
      throw new ServiceUnavailableException('No se pudo confirmar el envío. Revisa el estado en Invitaciones.');
    }
    return this.formatInviteSummary({ ...invite, deliveryStatus });
  }

  private async validateRecipient(tx: Prisma.TransactionClient, email: string) {
    const account = await tx.account.findUnique({
      where: { email },
      select: {
        role: true,
        status: true,
        collaborator: { select: { id: true } },
        roleProfiles: { where: { role: AccountRole.PATIENT }, select: { id: true } },
      },
    });
    if (!account) return;

    const canCollaborate = account.role !== AccountRole.DOCTOR && (
      account.role === AccountRole.PATIENT || account.role === AccountRole.COLLABORATOR || account.roleProfiles.length > 0
    );
    if (account.status !== AccountStatus.ACTIVE || !canCollaborate || account.collaborator) {
      throw new ConflictException('Esta cuenta no puede aceptar una nueva invitación de colaborador');
    }
  }

  private async lockInvite(tx: Prisma.TransactionClient, doctorId: string, id: string) {
    const where = { id, doctorId };
    const recipient = await tx.collaboratorInvite.findFirst({ where, select: { email: true } });
    if (!recipient) throw new NotFoundException('Invitación no encontrada');
    await lockCollaboratorInviteRecipient(tx, doctorId, recipient.email);
    const invite = await tx.collaboratorInvite.findFirst({ where });
    if (!invite) throw new NotFoundException('Invitación no encontrada');
    return invite;
  }

  private isSending(invite: CollaboratorInvite, now: Date) {
    return invite.deliveryStatus === CollaboratorInviteDeliveryStatus.SENDING
      && now.getTime() - (invite.lastDeliveryAttemptAt?.getTime() ?? 0) < DELIVERY_LEASE_MS;
  }

  private formatInviteSummary(invite: CollaboratorInvite) {
    const now = new Date();
    const expired = invite.status === InviteStatus.PENDING && invite.expiresAt <= now;
    const deliveryTimedOut = invite.deliveryStatus === CollaboratorInviteDeliveryStatus.SENDING && !this.isSending(invite, now);
    return {
      id: invite.id,
      email: invite.email,
      createdAt: invite.createdAt.toISOString(),
      expiresAt: invite.expiresAt.toISOString(),
      status: expired ? InviteStatus.EXPIRED : invite.status,
      deliveryStatus: deliveryTimedOut ? CollaboratorInviteDeliveryStatus.UNCONFIRMED : invite.deliveryStatus,
      lastDeliveryAttemptAt: invite.lastDeliveryAttemptAt?.toISOString() ?? null,
    };
  }

  private async findInviteByToken(token: string) {
    const tokenHash = this.hashToken(token);
    const invite = await this.prisma.collaboratorInvite.findUnique({
      where: { tokenHash },
      include: {
        permissions: { include: { permission: true } },
        agendas: true,
      },
    });
    if (!invite) {
      throw new BadRequestException('Invitacion invalida');
    }
    return invite;
  }

  private async resolvePermissions(keys: string[]) {
    if (!keys.length) {
      return [];
    }
    const permissions = await this.prisma.permission.findMany({
      where: { key: { in: keys } },
    });
    const foundKeys = new Set(permissions.map((permission) => permission.key));
    const missing = keys.filter((key) => !foundKeys.has(key));
    if (missing.length > 0) {
      throw new BadRequestException(
        `Permisos invalidos: ${missing.join(', ')}`,
      );
    }
    return permissions;
  }

  private async validateAgendas(doctorId: string, agendaIds: string[]) {
    if (!agendaIds.length) return;

    const baseUrl = this.config.get<string>('AVAILABILITY_BASE_URL')
      ?? 'http://availability-service:3012/availabilityms';
    let agendas: Array<{ id: string; doctorId: string }>;
    try {
      const response = await fetch(`${baseUrl.replace(/\/$/, '')}/availability/agendas/me`, {
        headers: { 'x-role': 'DOCTOR', 'x-subject-id': doctorId },
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) throw new Error('Error consultando agendas');
      agendas = await response.json();
      if (!Array.isArray(agendas)) throw new Error('Respuesta de agendas inválida');
    } catch {
      throw new ServiceUnavailableException('No se pudieron verificar las agendas');
    }

    const owned = new Set(agendas.filter((agenda) => agenda.doctorId === doctorId).map((agenda) => agenda.id));
    if (agendaIds.some((agendaId) => !owned.has(agendaId))) {
      throw new BadRequestException('Una o más agendas no pertenecen al médico');
    }
  }

  private async syncPermissionsCatalog() {
    await Promise.all(
      PERMISSIONS_CATALOG.map((permission) =>
        this.prisma.permission.upsert({
          where: { key: permission.key },
          update: {
            name: permission.name,
            description: permission.description ?? null,
          },
          create: {
            key: permission.key,
            name: permission.name,
            description: permission.description ?? null,
          },
        }),
      ),
    );
  }

  private generateToken() {
    return randomBytes(32).toString('hex');
  }

  private hashToken(token: string) {
    return createHash('sha256').update(token).digest('hex');
  }

  private normalizePhoneNumber(value: string) {
    const trimmed = value.replace(/[\s.-]/g, '');
    if (!trimmed.startsWith('+')) {
      return `+${trimmed}`;
    }
    return trimmed;
  }

  private formatInvite(invite: {
    id: string;
    doctorId: string;
    email: string;
    phoneNumber: string | null;
    expiresAt: Date;
    status: InviteStatus;
    permissions: Array<{ permission: { key: string } }>;
    agendas: Array<{ agendaId: string }>;
  }) {
    return {
      id: invite.id,
      doctorId: invite.doctorId,
      email: invite.email,
      phoneNumber: invite.phoneNumber ?? undefined,
      expiresAt: invite.expiresAt.toISOString(),
      status: invite.status,
      permissions: invite.permissions.map((entry) => entry.permission.key),
      agendaIds: invite.agendas.map((agenda) => agenda.agendaId),
    };
  }
}
