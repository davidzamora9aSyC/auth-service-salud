BEGIN;

-- Publicaciones de Ana Demo y colegas, para que el feed se vea en uso.
INSERT INTO meured_content."MeuredPost" (
  id, "authorAuthUserId", "categoryId", title, body, status, "createdAt", "updatedAt"
)
VALUES
  (
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa6',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    '11111111-1111-1111-1111-111111111111',
    'Consulta de control: hipertensión y adherencia en adulto joven',
    'Traigo un caso de consultorio: paciente de 34 años con HTA de reciente diagnóstico, tensión 148/96 en dos tomas y poca adherencia al losartán. ¿Qué pactan ustedes en la primera consulta de seguimiento y cómo registran la meta?',
    'PUBLISHED',
    now() - interval '3 hours',
    now() - interval '3 hours'
  ),
  (
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa7',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    '55555555-5555-5555-5555-555555555555',
    'Cómo organizo la agenda de un consultorio pequeño',
    'Dejo el esquema que uso en la demo: bloques de 20 minutos, un hueco de urgencias al mediodía y recordatorios la tarde anterior. Sirve para ver cómo se ve MeuRed cuando el consultorio ya está andando.',
    'PUBLISHED',
    now() - interval '20 hours',
    now() - interval '20 hours'
  ),
  (
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa8',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    '44444444-4444-4444-4444-444444444444',
    'Interacciones que reviso antes de recetar un AINE',
    'Checklist corto para atención primaria: función renal, anticoagulación, antecedente de úlcera y uso de IECA. Lo dejo como material de la cuenta de demostración para recorrer el foro de farmacología.',
    'PUBLISHED',
    now() - interval '2 days',
    now() - interval '2 days'
  )
ON CONFLICT (id) DO UPDATE
SET
  "authorAuthUserId" = EXCLUDED."authorAuthUserId",
  "categoryId" = EXCLUDED."categoryId",
  title = EXCLUDED.title,
  body = EXCLUDED.body,
  status = EXCLUDED.status,
  "updatedAt" = now();

INSERT INTO meured_content."MeuredComment" (
  id, "postId", "authorAuthUserId", "parentCommentId", body, status, "createdAt", "updatedAt"
)
VALUES
  (
    'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1',
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa6',
    'demo-u1',
    NULL,
    'En la primera visita pacto una meta de 130/80, pido creatinina y le dejo el registro de tensión en casa por 7 días.',
    'PUBLISHED',
    now() - interval '2 hours',
    now() - interval '2 hours'
  ),
  (
    'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2',
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa6',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    NULL,
    'Gracias, Laura. En la demo el paciente vuelve en 15 días con el registro. Así se ve el hilo cuando ya hay respuesta del consultorio.',
    'PUBLISHED',
    now() - interval '90 minutes',
    now() - interval '90 minutes'
  ),
  (
    'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb3',
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1',
    '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79',
    NULL,
    'En consulta externa me sirvió bloquear un viernes al mes sin agenda, solo para notas y recesos. Lo dejo como experiencia de la cuenta demo.',
    'PUBLISHED',
    now() - interval '8 hours',
    now() - interval '8 hours'
  ),
  (
    'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb4',
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2',
    'demo-u3',
    NULL,
    'Yo pediría hemocultivos y frotis antes de cerrar a autoinmune. El caso está bien armado para discutir en el foro.',
    'PUBLISHED',
    now() - interval '4 hours',
    now() - interval '4 hours'
  ),
  (
    'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb5',
    'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa5',
    'demo-u1',
    NULL,
    'Sumo: no pegar identificadores en el prompt y guardar la fuente que sí revisé en la historia.',
    'PUBLISHED',
    now() - interval '5 hours',
    now() - interval '5 hours'
  )
ON CONFLICT (id) DO UPDATE
SET body = EXCLUDED.body, status = EXCLUDED.status, "updatedAt" = now();

INSERT INTO meured_content."MeuredVote" (
  id, "targetType", "targetId", "authUserId", value, "createdAt", "updatedAt"
)
VALUES
  ('cccccccc-cccc-cccc-cccc-ccccccccccc1', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa6', 'demo-u1', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc2', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa6', 'demo-u2', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc3', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa6', 'demo-u3', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc4', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc5', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'demo-u2', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc6', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2', 'demo-u1', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc7', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2', '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc8', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa5', 'demo-u3', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-ccccccccccc9', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa7', 'demo-u1', 1, now(), now()),
  ('cccccccc-cccc-cccc-cccc-cccccccccc10', 'POST', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa8', 'demo-u2', 1, now(), now())
ON CONFLICT ("targetType", "targetId", "authUserId") DO UPDATE
SET value = EXCLUDED.value, "updatedAt" = now();

INSERT INTO meured_content."MeuredPostBookmark" (id, "authUserId", "postId", "createdAt")
VALUES
  ('dddddddd-dddd-dddd-dddd-ddddddddddd1', '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2', now()),
  ('dddddddd-dddd-dddd-dddd-ddddddddddd2', '3f1287ff-cae4-4bcd-9bf3-d55a6b9fbe79', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3', now())
ON CONFLICT ("authUserId", "postId") DO NOTHING;

COMMIT;
