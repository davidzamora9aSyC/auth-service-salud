import { ArrayUnique, IsArray, IsEmail, IsInt, IsOptional, IsString, Min } from 'class-validator';

export class CreateCollaboratorInviteDto {
  @IsEmail()
  email!: string;

  @IsOptional()
  @IsString()
  phoneNumber?: string;

  @IsArray()
  @IsString({ each: true })
  permissions!: string[];

  @IsOptional()
  @IsArray()
  @ArrayUnique()
  @IsString({ each: true })
  agendaIds?: string[];

  @IsOptional()
  @IsInt()
  @Min(15)
  expiresInMinutes?: number;
}
