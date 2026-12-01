"""Genera la base de datos ficticia de la UNSA (datos_unsa/unsa.db).

Todos los datos son inventados: nombres, DNI, correos y montos se generan al azar con una semilla
fija, así que cada ejecución produce la misma base. Uso:  python datos_unsa/generar_unsa.py
"""
from __future__ import annotations

import hashlib
import random
import sqlite3
from pathlib import Path

DB = Path(__file__).resolve().parent / "unsa.db"
R = random.Random(2026)

NOMBRES = ["Lucía", "Marco", "Valeria", "José", "Camila", "Diego", "Fernanda", "Luis", "Andrea", "Renzo",
           "Milagros", "Carlos", "Daniela", "Kevin", "Rosa", "Jorge", "Ximena", "Miguel", "Paola", "Bruno"]
APELLIDOS = ["Quispe", "Mamani", "Flores", "Huamán", "Condori", "Torres", "Vargas", "Chávez", "Ramos", "Apaza",
             "Paredes", "Salas", "Cáceres", "Delgado", "Zegarra", "Linares", "Medina", "Begazo", "Pinto", "Rivera"]
ESCUELAS = ["Ingeniería de Sistemas", "Medicina", "Derecho", "Contabilidad", "Arquitectura", "Biología",
            "Ingeniería Civil", "Psicología"]
CURSOS = ["Auditoría de Sistemas", "Base de Datos", "Cálculo I", "Anatomía", "Derecho Civil", "Estadística",
          "Programación", "Física I"]
CALLES = ["Av. Independencia", "Calle Mercaderes", "Av. Ejército", "Calle San Agustín", "Av. Venezuela", "Calle Jerusalén"]


def dni() -> str:
    return f"{R.randint(40000000, 79999999)}"


def celular() -> str:
    return "9" + "".join(str(R.randint(0, 9)) for _ in range(8))


def persona():
    n, a1, a2 = R.choice(NOMBRES), R.choice(APELLIDOS), R.choice(APELLIDOS)
    usuario = (n[0] + a1).lower().translate(str.maketrans("áéíóúñ", "aeioun"))
    return n, f"{a1} {a2}", usuario


def fecha(y0: int, y1: int) -> str:
    return f"{R.randint(y0, y1)}-{R.randint(1, 12):02d}-{R.randint(1, 28):02d}"


def main() -> None:
    DB.unlink(missing_ok=True)
    con = sqlite3.connect(DB)
    c = con.cursor()
    c.executescript("""
    CREATE TABLE estudiantes (id INTEGER PRIMARY KEY, cui TEXT, dni TEXT, nombres TEXT, apellidos TEXT,
        correo_institucional TEXT, telefono TEXT, direccion TEXT, fecha_nacimiento TEXT, escuela_profesional TEXT);
    CREATE TABLE matriculas (id INTEGER PRIMARY KEY, estudiante_id INTEGER, semestre TEXT, curso TEXT, creditos INTEGER, monto_pagado REAL);
    CREATE TABLE notas (id INTEGER PRIMARY KEY, estudiante_id INTEGER, curso TEXT, nota_final INTEGER, docente_id INTEGER);
    CREATE TABLE docentes (id INTEGER PRIMARY KEY, dni TEXT, nombres TEXT, apellidos TEXT, correo_institucional TEXT,
        telefono TEXT, grado_academico TEXT, categoria TEXT);
    CREATE TABLE planilla_docentes (id INTEGER PRIMARY KEY, docente_id INTEGER, periodo TEXT, sueldo_bruto REAL,
        num_cuenta_bancaria TEXT, banco TEXT, afp TEXT);
    CREATE TABLE pagos_tramites (id INTEGER PRIMARY KEY, estudiante_id INTEGER, concepto TEXT, monto REAL,
        num_tarjeta_hash TEXT, pasarela TEXT);
    CREATE TABLE topico_salud (id INTEGER PRIMARY KEY, estudiante_id INTEGER, fecha_atencion TEXT, diagnostico TEXT,
        tratamiento TEXT, alergias TEXT, grupo_sanguineo TEXT);
    CREATE TABLE control_acceso (id INTEGER PRIMARY KEY, persona_dni TEXT, huella_template BLOB, fecha_hora TEXT,
        puerta TEXT, ip_lector TEXT);
    CREATE TABLE biblioteca_prestamos (id INTEGER PRIMARY KEY, estudiante_id INTEGER, libro TEXT, fecha_prestamo TEXT,
        fecha_devolucion TEXT, multa REAL);
    CREATE TABLE postulantes_admision (id INTEGER PRIMARY KEY, dni TEXT, nombres TEXT, apellidos TEXT, correo TEXT,
        telefono TEXT, colegio_procedencia TEXT, puntaje REAL, discapacidad TEXT);
    CREATE TABLE bolsa_trabajo_egresados (id INTEGER PRIMARY KEY, nombres TEXT, apellidos TEXT, correo_personal TEXT,
        telefono TEXT, carrera TEXT, empresa_actual TEXT, acepta_ofertas INTEGER);
    CREATE TABLE usuarios_campus_virtual (id INTEGER PRIMARY KEY, usuario TEXT, correo_institucional TEXT,
        password_hash TEXT, ultimo_acceso TEXT, ip_ultimo_acceso TEXT);
    """)

    for i in range(1, 41):
        n, a, u = persona()
        c.execute("INSERT INTO estudiantes VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (i, f"20{R.randint(19, 26)}{R.randint(100000, 999999)}", dni(), n, a, f"{u}{i}@unsa.edu.pe", celular(),
                   f"{R.choice(CALLES)} {R.randint(100, 999)}, Arequipa", fecha(1998, 2007), R.choice(ESCUELAS)))
        for _ in range(2):
            c.execute("INSERT INTO matriculas (estudiante_id, semestre, curso, creditos, monto_pagado) VALUES (?,?,?,?,?)",
                      (i, "2026-II", R.choice(CURSOS), R.choice([3, 4, 5]), round(R.uniform(20, 120), 2)))
            c.execute("INSERT INTO notas (estudiante_id, curso, nota_final, docente_id) VALUES (?,?,?,?)",
                      (i, R.choice(CURSOS), R.randint(6, 19), R.randint(1, 12)))
    for i in range(1, 13):
        n, a, u = persona()
        c.execute("INSERT INTO docentes VALUES (?,?,?,?,?,?,?,?)",
                  (i, dni(), n, a, f"{u}@unsa.edu.pe", celular(), R.choice(["Magíster", "Doctor"]),
                   R.choice(["Principal", "Asociado", "Auxiliar"])))
        c.execute("INSERT INTO planilla_docentes (docente_id, periodo, sueldo_bruto, num_cuenta_bancaria, banco, afp) VALUES (?,?,?,?,?,?)",
                  (i, "2026-10", round(R.uniform(3500, 9500), 2), f"215{R.randint(10**10, 10**11 - 1)}", "BCP",
                   R.choice(["Prima", "Integra", "Habitat"])))
    tarjetas = ["4111111111111111", "5500000000000004", "4012888888881881"]  # números de prueba en claro
    for i in range(1, 16):
        c.execute("INSERT INTO pagos_tramites (estudiante_id, concepto, monto, num_tarjeta_hash, pasarela) VALUES (?,?,?,?,?)",
                  (R.randint(1, 40), R.choice(["Carné universitario", "Constancia de estudios", "Grado de bachiller"]),
                   R.choice([15.0, 25.0, 450.0]), R.choice(tarjetas), "Niubiz"))
    for i in range(1, 13):
        c.execute("INSERT INTO topico_salud (estudiante_id, fecha_atencion, diagnostico, tratamiento, alergias, grupo_sanguineo) VALUES (?,?,?,?,?,?)",
                  (R.randint(1, 40), fecha(2026, 2026), R.choice(["Gastritis", "Migraña", "Esguince de tobillo", "Ansiedad"]),
                   R.choice(["Reposo", "Paracetamol 500 mg", "Derivación a psicología"]), R.choice(["Ninguna", "Penicilina", "Polen"]),
                   R.choice(["O+", "A+", "B+", "O-"])))
    for i in range(1, 21):
        c.execute("INSERT INTO control_acceso (persona_dni, huella_template, fecha_hora, puerta, ip_lector) VALUES (?,?,?,?,?)",
                  (dni(), hashlib.sha256(str(i).encode()).digest(), f"2026-11-{R.randint(1, 28):02d} 0{R.randint(7, 9)}:{R.randint(10, 59)}",
                   R.choice(["Puerta 1 - Av. Independencia", "Puerta 3 - Ingenierías"]), f"10.20.1.{R.randint(10, 60)}"))
    libros = ["Sistemas de bases de datos", "Auditoría informática", "Cálculo de una variable", "Derecho constitucional"]
    for i in range(1, 21):
        c.execute("INSERT INTO biblioteca_prestamos (estudiante_id, libro, fecha_prestamo, fecha_devolucion, multa) VALUES (?,?,?,?,?)",
                  (R.randint(1, 40), R.choice(libros), fecha(2026, 2026), fecha(2026, 2026), R.choice([0.0, 0.0, 2.5])))
    for i in range(1, 26):
        n, a, u = persona()
        c.execute("INSERT INTO postulantes_admision (dni, nombres, apellidos, correo, telefono, colegio_procedencia, puntaje, discapacidad) VALUES (?,?,?,?,?,?,?,?)",
                  (dni(), n, a, f"{u}{i}@gmail.com", celular(), R.choice(["I.E. Independencia", "Colegio San José", "I.E. Mariano Melgar"]),
                   round(R.uniform(40, 95), 2), R.choice(["Ninguna", "Ninguna", "Ninguna", "Visual", "Motora"])))
    for i in range(1, 16):
        n, a, u = persona()
        c.execute("INSERT INTO bolsa_trabajo_egresados (nombres, apellidos, correo_personal, telefono, carrera, empresa_actual, acepta_ofertas) VALUES (?,?,?,?,?,?,?)",
                  (n, a, f"{u}.egresado{i}@gmail.com", celular(), R.choice(ESCUELAS), R.choice(["Cerro Verde", "BCP", "Independiente", "Gloria"]), 1))
    for i in range(1, 31):
        n, a, u = persona()
        c.execute("INSERT INTO usuarios_campus_virtual (usuario, correo_institucional, password_hash, ultimo_acceso, ip_ultimo_acceso) VALUES (?,?,?,?,?)",
                  (f"{u}{i}", f"{u}{i}@unsa.edu.pe", hashlib.sha256(f"clave{i}".encode()).hexdigest(),
                   f"2026-11-{R.randint(1, 28):02d} {R.randint(8, 22)}:{R.randint(10, 59)}", f"190.43.{R.randint(1, 250)}.{R.randint(1, 250)}"))
    con.commit()
    counts = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
              for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()}
    con.close()
    print(f"Base creada: {DB}")
    for t, n in counts.items():
        print(f"  {t:<26} {n} registros")


if __name__ == "__main__":
    main()
