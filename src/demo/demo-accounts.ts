export const DEMO_PASSWORD = 'DemoMeuDoc2026';

export type DemoAccountMode = 'FRESH' | 'READY';
export type DemoAccountRole =
  | 'PATIENT'
  | 'DOCTOR'
  | 'CLINIC'
  | 'EMPLOYER'
  | 'CLINIC_ADMIN'
  | 'CLINIC_SECRETARY'
  | 'EMPLOYER_BILLING'
  | 'COLLABORATOR'
  | 'ADMIN';

export type DemoAccountSpec = {
  email: string;
  password: string;
  phoneNumber: string;
  role: DemoAccountRole;
  mode: DemoAccountMode;
  firstName: string;
  lastName: string;
  companyName?: string;
  taxId?: string;
  documentNumber?: string;
  specialty?: string;
  hostEmail?: string;
  staffRole?: 'SECRETARY' | 'ADMIN';
};

export const DEMO_ACCOUNTS: DemoAccountSpec[] = [
  {
    email: 'paciente.nuevo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110001',
    role: 'PATIENT',
    mode: 'FRESH',
    firstName: 'Camila',
    lastName: 'Demo',
  },
  {
    email: 'paciente.activo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110002',
    role: 'PATIENT',
    mode: 'READY',
    firstName: 'Luis',
    lastName: 'Demo',
    documentNumber: '9000000012',
  },
  {
    email: 'doctor.nuevo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110003',
    role: 'DOCTOR',
    mode: 'FRESH',
    firstName: 'Andres',
    lastName: 'Demo',
  },
  {
    email: 'doctor.activo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110004',
    role: 'DOCTOR',
    mode: 'READY',
    firstName: 'Ana',
    lastName: 'Demo',
    documentNumber: '9000000014',
  },
  {
    email: 'odontologo.activo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110014',
    role: 'DOCTOR',
    mode: 'READY',
    firstName: 'Valeria',
    lastName: 'Demo',
    documentNumber: '9000000015',
    specialty: 'Odontología',
  },
  {
    email: 'clinica.nuevo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110005',
    role: 'CLINIC',
    mode: 'FRESH',
    firstName: 'Clinica',
    lastName: 'Nueva',
  },
  {
    email: 'clinica.activo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110006',
    role: 'CLINIC',
    mode: 'READY',
    firstName: 'Clinica',
    lastName: 'Activa',
    taxId: '9001110006',
  },
  {
    email: 'empresa.nuevo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110007',
    role: 'EMPLOYER',
    mode: 'FRESH',
    firstName: 'Empresa',
    lastName: 'Nueva',
    companyName: 'Empresa Demo Nueva',
    taxId: '9001110007',
  },
  {
    email: 'empresa.activo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110008',
    role: 'EMPLOYER',
    mode: 'READY',
    firstName: 'Empresa',
    lastName: 'Activa',
    companyName: 'Empresa Demo Activa',
    taxId: '9001110008',
  },
  {
    email: 'clinica.admin@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110009',
    role: 'CLINIC_ADMIN',
    mode: 'READY',
    firstName: 'Laura',
    lastName: 'Demo',
    hostEmail: 'clinica.activo@demo.meudoc.co',
  },
  {
    email: 'clinica.secretaria@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110010',
    role: 'CLINIC_SECRETARY',
    mode: 'READY',
    firstName: 'Sofia',
    lastName: 'Demo',
    hostEmail: 'clinica.activo@demo.meudoc.co',
  },
  {
    email: 'empresa.facturacion@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110011',
    role: 'EMPLOYER_BILLING',
    mode: 'READY',
    firstName: 'Marta',
    lastName: 'Demo',
    hostEmail: 'empresa.activo@demo.meudoc.co',
  },
  {
    email: 'doctor.colaborador@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110012',
    role: 'COLLABORATOR',
    mode: 'READY',
    firstName: 'Pablo',
    lastName: 'Demo',
    hostEmail: 'doctor.activo@demo.meudoc.co',
    staffRole: 'ADMIN',
  },
  {
    email: 'secretaria.demo@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110015',
    role: 'COLLABORATOR',
    mode: 'READY',
    firstName: 'Sofia',
    lastName: 'Secretaria',
    hostEmail: 'doctor.activo@demo.meudoc.co',
    staffRole: 'SECRETARY',
  },
  {
    email: 'superadmin@demo.meudoc.co',
    password: DEMO_PASSWORD,
    phoneNumber: '+573001110013',
    role: 'ADMIN',
    mode: 'READY',
    firstName: 'Super',
    lastName: 'Admin',
  },
];

const byEmail = new Map(DEMO_ACCOUNTS.map((account) => [account.email, account]));

export const findDemoAccount = (email: string) => byEmail.get(email.trim().toLowerCase()) ?? null;
