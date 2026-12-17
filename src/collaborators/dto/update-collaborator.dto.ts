import { CollaboratorStatus } from '@prisma/client';
import { ArrayUnique, IsArray, IsEnum, IsOptional, IsString } from 'class-validator';

export class UpdateCollaboratorDto {
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  permissions?: string[];

  @IsOptional()
  @IsArray()
  @ArrayUnique()
  @IsString({ each: true })
  agendaIds?: string[];

  @IsOptional()
  @IsEnum(CollaboratorStatus)
  status?: CollaboratorStatus;
}
