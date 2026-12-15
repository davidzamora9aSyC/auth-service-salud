import {
  Body, Controller, DefaultValuePipe, Delete, ForbiddenException, Get, Headers,
  Param, ParseIntPipe, Patch, Post, Query,
} from '@nestjs/common';
import { CollaboratorsService } from './collaborators.service';
import { CreateCollaboratorInviteDto } from './dto/create-collaborator-invite.dto';
import { UpdateCollaboratorDto } from './dto/update-collaborator.dto';

@Controller('collaborators')
export class CollaboratorsController {
  constructor(private readonly collaboratorsService: CollaboratorsService) {}

  @Post('invites')
  async createInvite(
    @Body() dto: CreateCollaboratorInviteDto,
    @Headers('x-role') role?: string,
    @Headers('x-subject-id') subjectId?: string,
    @Headers('x-auth-user-id') authUserId?: string,
  ) {
    const doctorId = this.requireDoctor(role, subjectId);
    if (!authUserId) {
      throw new ForbiddenException('La invitación requiere un contexto médico');
    }
    return this.collaboratorsService.createInvite(dto, doctorId, authUserId);
  }

  @Get('invites')
  listInvites(
    @Headers('x-role') role: string | undefined,
    @Headers('x-subject-id') subjectId: string | undefined,
    @Query('page', new DefaultValuePipe(1), ParseIntPipe) page: number,
  ) {
    return this.collaboratorsService.listInvites(this.requireDoctor(role, subjectId), page);
  }

  @Post('invites/:inviteId/resend')
  resendInvite(
    @Param('inviteId') inviteId: string,
    @Headers('x-role') role?: string,
    @Headers('x-subject-id') subjectId?: string,
  ) {
    return this.collaboratorsService.resendInvite(this.requireDoctor(role, subjectId), inviteId);
  }

  @Delete('invites/:inviteId')
  revokeInvite(
    @Param('inviteId') inviteId: string,
    @Headers('x-role') role?: string,
    @Headers('x-subject-id') subjectId?: string,
  ) {
    return this.collaboratorsService.revokeInvite(this.requireDoctor(role, subjectId), inviteId);
  }

  @Get('invites/:token')
  getInvite(@Param('token') token: string) {
    return this.collaboratorsService.getInviteByToken(token);
  }

  @Get()
  listCollaborators(
    @Headers('x-role') role?: string,
    @Headers('x-subject-id') subjectId?: string,
  ) {
    if (role === 'COLLABORATOR' && subjectId) {
      return this.collaboratorsService.listCollaborators(subjectId);
    }
    return this.collaboratorsService.listCollaborators(this.requireDoctor(role, subjectId));
  }

  @Patch(':collaboratorId')
  updateCollaborator(
    @Param('collaboratorId') collaboratorId: string,
    @Body() dto: UpdateCollaboratorDto,
    @Headers('x-role') role?: string,
    @Headers('x-subject-id') subjectId?: string,
  ) {
    return this.collaboratorsService.updateCollaborator(this.requireDoctor(role, subjectId), collaboratorId, dto);
  }

  @Delete(':collaboratorId')
  disableCollaborator(
    @Param('collaboratorId') collaboratorId: string,
    @Headers('x-role') role?: string,
    @Headers('x-subject-id') subjectId?: string,
  ) {
    return this.collaboratorsService.disableCollaborator(this.requireDoctor(role, subjectId), collaboratorId);
  }

  private requireDoctor(role?: string, subjectId?: string) {
    if (role !== 'DOCTOR' || !subjectId) {
      throw new ForbiddenException('Se requiere la sesión del médico titular');
    }
    return subjectId;
  }
}
