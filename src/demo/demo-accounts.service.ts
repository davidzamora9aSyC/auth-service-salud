import { createHash, randomBytes } from 'node:crypto';
import { Inject, Injectable, Logger, OnModuleInit, forwardRef } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  Account,
  AccountRole,
  AccountStatus,
  CollaboratorInviteDeliveryStatus,
  CollaboratorStatus,
  InviteStatus,
  OnboardingStatus,
  ProductAccessStatus,
  ProductCode,
  ProductRole,
} from '@prisma/client';
import * as argon2 from 'argon2';
import { AuthService } from '../auth/auth.service';
import { PrismaService } from '../prisma/prisma.service';
import { DEMO_ACCOUNTS, DEMO_PASSWORD, DemoAccountSpec, findDemoAccount } from './demo-accounts';

const COLLABORATOR_PERMISSION_KEYS = [
  'patients.read',
  'patient_messages.manage',
  'efficiency.read',
  'appointments.report.read',
  'income.report.read',
  'campaigns.manage',
  'settings.manage',
  'payments.list.read',
  'services.manage',
];

const SECRETARY_PERMISSION_KEYS = [
  'patients.read',
  'patient_messages.manage',
  'appointments.report.read',
  'payments.list.read',
];

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

@Injectable()
export class DemoAccountsService implements OnModuleInit {
  private readonly logger = new Logger(DemoAccountsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService,
    @Inject(forwardRef(() => AuthService))
    private readonly auth: AuthService,
  ) {}

  onModuleInit() {
    if (this.config.get<string>('DEMO_ACCOUNTS_ENABLED') === 'false') {
      return;
    }
    void this.ensureWithRetry();
  }

  async acceptPassword(account: Account, password: string) {
    const spec = findDemoAccount(account.email);
    if (!spec || password !== DEMO_PASSWORD) {
      return false;
    }
    const matches = await argon2.verify(account.passwordHash, password + account.salt).catch(() => false);
    if (!matches) {
      const passwordHash = await argon2.hash(password + account.salt, { type: argon2.argon2id });
      await this.prisma.account.update({
        where: { id: account.id },
        data: {
          passwordHash,
          status: AccountStatus.ACTIVE,
          twoFactorEnabled: false,
          twoFactorMethod: null,
          twoFactorSecret: null,
          pendingTwoFactorSecret: null,
          deletedAt: null,
        },
      });
    }
    return true;
  }

  async prepareLogin(account: Account) {
    const spec = findDemoAccount(account.email);
    if (!spec) {
      return account;
    }
    await this.prisma.account.update({
      where: { id: account.id },
      data: {
        status: AccountStatus.ACTIVE,
        twoFactorEnabled: false,
        twoFactorMethod: null,
        twoFactorSecret: null,
        pendingTwoFactorSecret: null,
        deletedAt: null,
      },
    });
    await this.applyAuthOnboarding(
      account.id,
      spec,
      spec.mode === 'READY' ? OnboardingStatus.COMPLETE : OnboardingStatus.PENDING,
    );
    await this.syncDownstream(await this.reload(account.id), spec).catch((error) => {
      this.logger.warn(
        `No se pudo sincronizar la cuenta demo ${spec.email}: ${error instanceof Error ? error.message : error}`,
      );
    });
    return this.reload(account.id);
  }

  private async ensureWithRetry() {
    for (let attempt = 1; attempt <= 8; attempt += 1) {
      try {
        await this.ensureAll();
        this.logger.log('Cuentas demo listas');
        return;
      } catch (error) {
        this.logger.warn(
          `Intento ${attempt} de cuentas demo fallo: ${error instanceof Error ? error.message : error}`,
        );
        await sleep(5000 * attempt);
      }
    }
    this.logger.error('No se pudieron dejar listas las cuentas demo');
  }

  private async ensureAll() {
    for (const spec of DEMO_ACCOUNTS) {
      let account = await this.prisma.account.findUnique({ where: { email: spec.email } });
      if (!account && this.isLinkedDemo(spec)) {
        account = await this.createLinkedAccount(spec);
      } else if (!account) {
        await this.auth.register({
          email: spec.email,
          password: spec.password.length >= 15 ? spec.password : `${spec.password}!`,
          phoneNumber: spec.phoneNumber,
          role: spec.role as AccountRole,
          firstName: spec.firstName,
          lastName: spec.lastName,
          companyName: spec.companyName,
          taxId: spec.taxId,
        });
        account = await this.prisma.account.findUnique({ where: { email: spec.email } });
      }
      if (!account) {
        throw new Error(`No quedo creada la cuenta ${spec.email}`);
      }
      await this.acceptPassword(account, DEMO_PASSWORD);
      await this.applyAuthOnboarding(
        account.id,
        spec,
        spec.mode === 'READY' ? OnboardingStatus.COMPLETE : OnboardingStatus.PENDING,
      );
      await this.syncDownstream(await this.reload(account.id), spec);
    }
  }

  private async reload(accountId: string) {
    const account = await this.prisma.account.findUnique({ where: { id: accountId } });
    if (!account) {
      throw new Error('Cuenta demo no encontrada');
    }
    return account;
  }

  private isLinkedDemo(spec: DemoAccountSpec) {
    return spec.role === 'CLINIC_ADMIN'
      || spec.role === 'CLINIC_SECRETARY'
      || spec.role === 'EMPLOYER_BILLING'
      || spec.role === 'COLLABORATOR'
      || spec.role === 'ADMIN';
  }

  private async createLinkedAccount(spec: DemoAccountSpec) {
    const salt = randomBytes(24).toString('hex');
    const role = spec.role === 'ADMIN'
      ? AccountRole.ADMIN
      : spec.role === 'CLINIC_ADMIN' || spec.role === 'CLINIC_SECRETARY'
        ? AccountRole.CLINIC
        : spec.role === 'COLLABORATOR'
          ? AccountRole.COLLABORATOR
          : AccountRole.MEMBER;
    return this.prisma.account.create({
      data: {
        email: spec.email,
        passwordHash: 'pending',
        salt,
        role,
        phoneNumber: spec.phoneNumber,
        onboardingStatus: OnboardingStatus.COMPLETE,
      },
    });
  }

  private async applyAuthOnboarding(accountId: string, spec: DemoAccountSpec, status: OnboardingStatus) {
    if (spec.role === 'PATIENT') {
      await this.prisma.accountRoleProfile.updateMany({
        where: { accountId, role: AccountRole.PATIENT },
        data: { onboardingStatus: status },
      });
      return;
    }
    if (spec.role === 'COLLABORATOR' || spec.role === 'ADMIN') {
      await this.prisma.account.update({
        where: { id: accountId },
        data: {
          role: spec.role === 'ADMIN' ? AccountRole.ADMIN : undefined,
          onboardingStatus: OnboardingStatus.COMPLETE,
        },
      });
      if (spec.role === 'ADMIN') {
        await this.prisma.accountRoleProfile.upsert({
          where: { accountId_role: { accountId, role: AccountRole.ADMIN } },
          create: {
            accountId,
            role: AccountRole.ADMIN,
            onboardingStatus: OnboardingStatus.COMPLETE,
          },
          update: { onboardingStatus: OnboardingStatus.COMPLETE },
        });
      }
      return;
    }
    const role = spec.role === 'CLINIC_ADMIN' || spec.role === 'CLINIC_SECRETARY'
      ? AccountRole.CLINIC
      : spec.role === 'EMPLOYER_BILLING'
        ? AccountRole.EMPLOYER
        : spec.role as AccountRole;
    await this.prisma.account.update({
      where: { id: accountId },
      data: { onboardingStatus: status },
    });
    await this.prisma.accountRoleProfile.updateMany({
      where: { accountId, role },
      data: { onboardingStatus: status },
    });
  }

  private async syncDownstream(account: Account, spec: DemoAccountSpec) {
    if (spec.role === 'PATIENT') {
      await this.postJson(this.usersUrl('/patients/internal/demo/sync'), {
        authUserId: account.id,
        mode: spec.mode,
        firstName: spec.firstName,
        lastName: spec.lastName,
        documentNumber: spec.documentNumber,
      }, { 'x-role': 'SYSTEM' });
      return;
    }
    if (spec.role === 'DOCTOR' && account.doctorId) {
      await this.postJson(this.doctorsUrl('/internal/demo/sync'), {
        doctorId: account.doctorId,
        authUserId: account.id,
        email: account.email,
        phoneNumber: account.phoneNumber,
        fullName: `${spec.firstName} ${spec.lastName}`.trim(),
        mode: spec.mode,
        documentNumber: spec.documentNumber,
        specialty: spec.specialty,
      }, { 'x-role': 'SYSTEM' });
      await this.postJson(this.subscriptionsUrl('/internal/demo/subscription'), {
        subscriberType: 'DOCTOR',
        subscriberId: account.doctorId,
        mode: spec.mode,
      }, this.subscriptionHeaders()).catch((error) => {
        this.logger.warn(
          `Plan demo de ${spec.email} pendiente: ${error instanceof Error ? error.message : error}`,
        );
      });
      await this.postJson(this.invoicingUrl('/integration/internal/demo/reset'), {
        issuerType: 'DOCTOR',
        issuerId: account.doctorId,
      }, { 'x-role': 'SYSTEM' }).catch((error) => {
        this.logger.warn(
          `Facturacion demo de ${spec.email} pendiente: ${error instanceof Error ? error.message : error}`,
        );
      });
      if (spec.mode === 'READY') {
        await this.postJson(this.usersUrl('/patients/internal/demo/roster'), {
          doctorId: account.doctorId,
          recordedByAuthUserId: account.id,
        }, { 'x-role': 'SYSTEM' }).catch((error) => {
          this.logger.warn(
            `Pacientes demo de ${spec.email} pendientes: ${error instanceof Error ? error.message : error}`,
          );
        });
      }
      return;
    }
    if (spec.role === 'CLINIC') {
      await this.postJson(this.clinicsUrl('/clinics/internal/demo/sync'), {
        authUserId: account.id,
        email: account.email,
        phoneNumber: account.phoneNumber,
        mode: spec.mode,
        clinicName: spec.mode === 'READY' ? 'Clinica Demo Activa' : 'Clinica Demo Nueva',
        taxId: spec.taxId,
      }, { 'x-role': 'SYSTEM' });
      return;
    }
    if (spec.role === 'EMPLOYER' && account.employerId) {
      await this.postJson(this.employersUrl('/employers/internal/demo/sync'), {
        employerId: account.employerId,
        mode: spec.mode,
      }, this.employerHeaders());
      await this.postJson(this.subscriptionsUrl('/internal/demo/subscription'), {
        subscriberType: 'EMPLOYER',
        subscriberId: account.employerId,
        mode: 'READY',
      }, this.subscriptionHeaders()).catch((error) => {
        this.logger.warn(
          `Plan demo de ${spec.email} pendiente: ${error instanceof Error ? error.message : error}`,
        );
      });
      return;
    }
    if (spec.role === 'CLINIC_ADMIN' || spec.role === 'CLINIC_SECRETARY') {
      await this.syncClinicStaff(account, spec);
      return;
    }
    if (spec.role === 'EMPLOYER_BILLING') {
      await this.syncEmployerBilling(account, spec);
      return;
    }
    if (spec.role === 'COLLABORATOR') {
      await this.syncCollaborator(account, spec);
      return;
    }
    if (spec.role === 'ADMIN') {
      await this.syncPlatformAdmin(account);
    }
  }

  private async syncPlatformAdmin(account: Account) {
    await this.prisma.accountProductAccess.upsert({
      where: {
        accountId_product_role: {
          accountId: account.id,
          product: ProductCode.MEUDOC_ADMIN,
          role: ProductRole.ADMIN,
        },
      },
      create: {
        accountId: account.id,
        product: ProductCode.MEUDOC_ADMIN,
        role: ProductRole.ADMIN,
        status: ProductAccessStatus.ACTIVE,
      },
      update: { status: ProductAccessStatus.ACTIVE },
    });
  }

  private async syncClinicStaff(account: Account, spec: DemoAccountSpec) {
    await this.prisma.accountRoleProfile.upsert({
      where: { accountId_role: { accountId: account.id, role: AccountRole.CLINIC } },
      create: {
        accountId: account.id,
        role: AccountRole.CLINIC,
        onboardingStatus: OnboardingStatus.COMPLETE,
      },
      update: { onboardingStatus: OnboardingStatus.COMPLETE },
    });
    await this.prisma.accountProductAccess.upsert({
      where: {
        accountId_product_role: {
          accountId: account.id,
          product: ProductCode.MEUDOC_PRO,
          role: ProductRole.MEDICAL_ENTITY,
        },
      },
      create: {
        accountId: account.id,
        product: ProductCode.MEUDOC_PRO,
        role: ProductRole.MEDICAL_ENTITY,
        status: ProductAccessStatus.ACTIVE,
      },
      update: { status: ProductAccessStatus.ACTIVE },
    });
    await this.postJson(this.clinicsUrl('/clinics/internal/demo/staff'), {
      authUserId: account.id,
      email: account.email,
      ownerEmail: spec.hostEmail,
      role: spec.role === 'CLINIC_SECRETARY' ? 'SECRETARY' : 'ADMIN',
    }, { 'x-role': 'SYSTEM' });
  }

  private async syncEmployerBilling(account: Account, spec: DemoAccountSpec) {
    const host = await this.hostAccount(spec);
    if (!host.employerId) {
      throw new Error(`La empresa demo ${spec.hostEmail} todavia no tiene employerId`);
    }
    await this.auth.grantEmployerAccess({
      accountId: account.id,
      employerId: host.employerId,
      productRole: ProductRole.EMPLOYER_BILLING,
    });
    await this.postJson(this.employersUrl('/employers/internal/demo/member'), {
      employerId: host.employerId,
      authUserId: account.id,
      productRole: 'EMPLOYER_BILLING',
      firstName: spec.firstName,
      lastName: spec.lastName,
    }, this.employerHeaders());
  }

  private async syncCollaborator(account: Account, spec: DemoAccountSpec) {
    const host = await this.hostAccount(spec);
    if (!host.doctorId) {
      throw new Error(`El doctor demo ${spec.hostEmail} todavia no tiene doctorId`);
    }
    const collaborator = await this.prisma.collaborator.upsert({
      where: { accountId: account.id },
      create: {
        accountId: account.id,
        doctorId: host.doctorId,
        firstName: spec.firstName,
        lastName: spec.lastName,
        status: CollaboratorStatus.ACTIVE,
      },
      update: {
        doctorId: host.doctorId,
        firstName: spec.firstName,
        lastName: spec.lastName,
        status: CollaboratorStatus.ACTIVE,
      },
    });
    const permissionKeys = spec.staffRole === 'SECRETARY'
      ? SECRETARY_PERMISSION_KEYS
      : COLLABORATOR_PERMISSION_KEYS;
    const permissions = await this.prisma.permission.findMany({
      where: { key: { in: permissionKeys } },
      select: { id: true },
    });
    if (permissions.length < permissionKeys.length) {
      throw new Error('El catalogo de permisos de colaborador todavia no esta listo');
    }
    await this.prisma.collaboratorPermission.deleteMany({ where: { collaboratorId: collaborator.id } });
    await this.prisma.collaboratorPermission.createMany({
      data: permissions.map((permission) => ({
        collaboratorId: collaborator.id,
        permissionId: permission.id,
      })),
      skipDuplicates: true,
    });
    const agendaIds = await this.doctorAgendaIds(host.doctorId);
    await this.prisma.collaboratorAgenda.deleteMany({ where: { collaboratorId: collaborator.id } });
    if (agendaIds.length) {
      await this.prisma.collaboratorAgenda.createMany({
        data: agendaIds.map((agendaId) => ({ collaboratorId: collaborator.id, agendaId })),
        skipDuplicates: true,
      });
    }
    await this.ensureDemoInvite({
      doctorId: host.doctorId,
      email: spec.email,
      status: InviteStatus.ACCEPTED,
      permissionKeys,
      agendaIds,
    });
    if (spec.staffRole === 'SECRETARY') {
      await this.ensureDemoInvite({
        doctorId: host.doctorId,
        email: 'invitacion.pendiente@demo.meudoc.co',
        status: InviteStatus.PENDING,
        permissionKeys: SECRETARY_PERMISSION_KEYS,
        agendaIds,
      });
    }
  }

  private async ensureDemoInvite(input: {
    doctorId: string;
    email: string;
    status: InviteStatus;
    permissionKeys: string[];
    agendaIds: string[];
  }) {
    const existing = await this.prisma.collaboratorInvite.findFirst({
      where: { doctorId: input.doctorId, email: input.email },
      orderBy: { createdAt: 'desc' },
      select: { id: true },
    });
    if (existing) return;
    const permissions = await this.prisma.permission.findMany({
      where: { key: { in: input.permissionKeys } },
      select: { id: true },
    });
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await this.prisma.collaboratorInvite.create({
      data: {
        doctorId: input.doctorId,
        email: input.email,
        tokenHash: createHash('sha256').update(randomBytes(32)).digest('hex'),
        expiresAt,
        status: input.status,
        deliveryStatus: CollaboratorInviteDeliveryStatus.SENT,
        lastDeliveryAttemptAt: new Date(),
        permissions: {
          create: permissions.map((permission) => ({ permissionId: permission.id })),
        },
        agendas: {
          create: input.agendaIds.map((agendaId) => ({ agendaId })),
        },
      },
    });
  }

  private async hostAccount(spec: DemoAccountSpec) {
    const host = spec.hostEmail
      ? await this.prisma.account.findUnique({ where: { email: spec.hostEmail } })
      : null;
    if (!host) {
      throw new Error(`Cuenta anfitriona ${spec.hostEmail ?? ''} no existe`);
    }
    return host;
  }

  private async doctorAgendaIds(doctorId: string) {
    const response = await fetch(this.doctorsUrl('/internal/demo/agendas'), {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-role': 'SYSTEM' },
      body: JSON.stringify({ doctorId }),
    });
    if (!response.ok) {
      this.logger.warn(`Agendas demo de ${doctorId} pendientes: ${response.status}`);
      return [];
    }
    const body = await response.json() as { agendaIds?: string[] };
    return Array.isArray(body.agendaIds) ? body.agendaIds.filter((id) => id.trim()) : [];
  }

  private usersUrl(path: string) {
    const base = this.config.get<string>('USERS_BASE_URL') ?? 'http://users-service:3008/usersms';
    return `${base.replace(/\/$/, '')}${path}`;
  }

  private doctorsUrl(path: string) {
    const base = this.config.get<string>('DOCTORS_BASE_URL') ?? 'http://doctors-service:3009/doctorsms';
    return `${base.replace(/\/$/, '')}${path}`;
  }

  private clinicsUrl(path: string) {
    const base = this.config.get<string>('CLINICS_INTERNAL_BASE_URL') ?? 'http://clinics-service:3025/clinicsms';
    return `${base.replace(/\/$/, '')}${path}`;
  }

  private employersUrl(path: string) {
    const base = this.config.get<string>('EMPLOYERS_BASE_URL') ?? 'http://employers-service:3041/employersms';
    return `${base.replace(/\/$/, '')}${path}`;
  }

  private invoicingUrl(path: string) {
    const base = this.config.get<string>('INVOICING_INTERNAL_BASE_URL') ?? 'http://invoicing-service:3040/invoicingms';
    return `${base.replace(/\/$/, '')}${path}`;
  }

  private subscriptionsUrl(path: string) {
    const base = this.config.get<string>('SUBSCRIPTIONS_INTERNAL_BASE_URL') ?? 'http://subscriptions-service:3013/subscriptionsms';
    return `${base.replace(/\/$/, '')}${path}`;
  }

  private employerHeaders() {
    const headers: Record<string, string> = { 'x-role': 'SYSTEM' };
    const token = this.config.get<string>('INTERNAL_SERVICE_TOKEN');
    if (token) {
      headers['x-internal-service-token'] = token;
    }
    return headers;
  }

  private subscriptionHeaders() {
    const headers: Record<string, string> = { 'x-role': 'SYSTEM' };
    const apiKey = this.config.get<string>('SUBSCRIPTIONS_INTERNAL_API_KEY');
    if (apiKey) {
      headers['x-api-key'] = apiKey;
    }
    return headers;
  }

  private async postJson(url: string, body: unknown, headers: Record<string, string>) {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(`${url} respondio ${response.status}: ${text}`);
    }
  }
}
