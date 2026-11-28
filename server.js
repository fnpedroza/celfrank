const express = require("express");
const mysql = require("mysql2/promise");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(__dirname));

const dbConfig = {
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT) || 3306,
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "3698",
  database: process.env.DB_NAME || "celfrank_F_db",
  ssl: process.env.DB_SSL === "false" ? false : (process.env.DB_HOST ? { rejectUnauthorized: false } : false),
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
};

const pool = mysql.createPool(dbConfig);
const sesionesActivas = new Map();

function hashPassword(password) {
  return crypto.createHash("sha256").update(String(password)).digest("hex");
}

function verifyPassword(plainPassword, storedHashOrPlain) {
  if (!storedHashOrPlain) return false;
  const candidateHash = hashPassword(plainPassword);
  return storedHashOrPlain === candidateHash || storedHashOrPlain === String(plainPassword);
}

function generateToken() {
  return crypto.randomBytes(32).toString("hex");
}

async function resolveSession(req) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";

  if (token && sesionesActivas.has(token)) {
    return sesionesActivas.get(token);
  }

  // Si viene un token local generado tras cambiar contraseña en el navegador,
  // verificamos que el usuario exista en la tabla usuarios de MySQL.
  if (token && token.startsWith("local-pass-")) {
    try {
      const encodedUser = token.slice("local-pass-".length);
      const decodedUser = decodeURIComponent(escape(atob(encodedUser)));
      const [rows] = await pool.query(
        "SELECT id, usuario, nombre, rol FROM usuarios WHERE LOWER(usuario) = LOWER(?) LIMIT 1",
        [decodedUser]
      );
      if (rows.length > 0) {
        const sessionData = {
          id: rows[0].id,
          usuario: rows[0].usuario,
          nombre: rows[0].nombre || rows[0].usuario,
          rol: rows[0].rol || "usuario",
          createdAt: Date.now()
        };
        sesionesActivas.set(token, sessionData);
        return sessionData;
      }
    } catch {
      return null;
    }
  }

  return null;
}

async function requireAuth(req, res, next) {
  const session = await resolveSession(req);
  if (!session) {
    return res.status(401).json({ ok: false, error: "Sesión expirada o no iniciada" });
  }
  req.user = session;
  next();
}

function isAdmin(user) {
  const rol = String(user?.rol || "").trim().toLowerCase();
  return rol === "admin" || rol === "administrador";
}

function requireAdmin(req, res, next) {
  if (!isAdmin(req.user)) {
    return res.status(403).json({ ok: false, error: "Acceso restringido a administradores" });
  }
  next();
}

async function ensureTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS usuarios (
      id INT AUTO_INCREMENT PRIMARY KEY,
      usuario VARCHAR(100) NOT NULL UNIQUE,
      nombre VARCHAR(150) NOT NULL,
      password VARCHAR(255) NOT NULL,
      rol VARCHAR(50) NOT NULL DEFAULT 'usuario',
      creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS clientes (
      id INT AUTO_INCREMENT PRIMARY KEY,
      codigo VARCHAR(20) NOT NULL UNIQUE,
      identificacion VARCHAR(30) NOT NULL,
      nombre VARCHAR(120) NOT NULL,
      apellidos VARCHAR(120) NOT NULL,
      telefono VARCHAR(40) NOT NULL,
      correo VARCHAR(150) DEFAULT '',
      direccion VARCHAR(200) DEFAULT ''
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS proveedores (
      id INT AUTO_INCREMENT PRIMARY KEY,
      codigo VARCHAR(20) NOT NULL UNIQUE,
      nombre VARCHAR(150) NOT NULL,
      nit VARCHAR(40) NOT NULL,
      telefono VARCHAR(40) NOT NULL,
      correo VARCHAR(150) DEFAULT '',
      direccion VARCHAR(200) DEFAULT ''
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS productos (
      id INT AUTO_INCREMENT PRIMARY KEY,
      codigo VARCHAR(30) NOT NULL UNIQUE,
      nombre VARCHAR(150) NOT NULL,
      categoria VARCHAR(80) NOT NULL,
      proveedor VARCHAR(50) DEFAULT '',
      descripcion TEXT,
      compra BIGINT NOT NULL DEFAULT 0,
      venta BIGINT NOT NULL DEFAULT 0,
      stock INT NOT NULL DEFAULT 0
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ventas (
      id INT AUTO_INCREMENT PRIMARY KEY,
      codigo VARCHAR(30) NOT NULL UNIQUE,
      fecha DATE NOT NULL,
      clienteId INT NOT NULL,
      cliente VARCHAR(180) NOT NULL,
      productoId INT NOT NULL,
      producto VARCHAR(150) NOT NULL,
      cantidad INT NOT NULL,
      precio BIGINT NOT NULL,
      total BIGINT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS historial (
      id INT AUTO_INCREMENT PRIMARY KEY,
      fecha DATE NOT NULL,
      productoId INT NULL,
      producto VARCHAR(150) NOT NULL,
      tipo VARCHAR(30) NOT NULL,
      cantidad INT NOT NULL,
      detalle VARCHAR(255) NOT NULL
    )
  `);

  const [adminRows] = await pool.query(
    "SELECT id FROM usuarios WHERE LOWER(usuario) = 'admin' LIMIT 1"
  );
  if (adminRows.length === 0) {
    await pool.query(
      "INSERT INTO usuarios (usuario, nombre, password, rol) VALUES (?, ?, ?, ?)",
      ["admin", "Administrador CELFRANK", hashPassword("admin123"), "administrador"]
    );
  }
}

app.post("/api/login", async (req, res) => {
  try {
    const { usuario, password } = req.body || {};
    if (!usuario || !password) {
      return res.status(400).json({ ok: false, error: "Ingresa usuario y contraseña" });
    }

    const [rows] = await pool.query(
      "SELECT id, usuario, nombre, password, rol FROM usuarios WHERE LOWER(usuario) = LOWER(?) LIMIT 1",
      [String(usuario).trim()]
    );

    if (rows.length === 0 || !verifyPassword(password, rows[0].password)) {
      return res.status(401).json({ ok: false, error: "Usuario o contraseña incorrectos" });
    }

    const userRecord = rows[0];
    const token = generateToken();
    const sessionUser = {
      id: userRecord.id,
      usuario: userRecord.usuario,
      nombre: userRecord.nombre || userRecord.usuario,
      rol: userRecord.rol || "usuario"
    };
    sesionesActivas.set(token, { ...sessionUser, createdAt: Date.now() });

    return res.json({ ok: true, token, usuario: sessionUser });
  } catch (err) {
    console.error("Error en /api/login:", err);
    return res.status(500).json({ ok: false, error: "Error interno del servidor" });
  }
});

app.post("/api/logout", async (req, res) => {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (token) sesionesActivas.delete(token);
  return res.json({ ok: true });
});

app.get("/api/todo", requireAuth, async (req, res) => {
  try {
    const [clientes] = await pool.query("SELECT * FROM clientes ORDER BY id DESC");
    const [productos] = await pool.query("SELECT * FROM productos ORDER BY id DESC");
    const [proveedores] = await pool.query("SELECT * FROM proveedores ORDER BY id DESC");
    const [ventas] = await pool.query("SELECT * FROM ventas ORDER BY id DESC");
    const [historial] = await pool.query("SELECT * FROM historial ORDER BY id DESC");

    return res.json({
      ok: true,
      clientes,
      productos,
      proveedores,
      ventas,
      historial
    });
  } catch (err) {
    console.error("Error en /api/todo:", err);
    return res.status(500).json({ ok: false, error: "Error al consultar los datos" });
  }
});

// Usuarios (solo administrador)
app.get("/api/usuarios", requireAuth, requireAdmin, async (req, res) => {
  try {
    const [usuarios] = await pool.query(
      "SELECT id, usuario, nombre, rol, creado_en FROM usuarios ORDER BY id DESC"
    );
    return res.json({ ok: true, usuarios });
  } catch (err) {
    console.error("Error en GET /api/usuarios:", err);
    return res.status(500).json({ ok: false, error: "Error al consultar usuarios" });
  }
});

app.post("/api/usuarios", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { usuario, nombre, password, rol } = req.body || {};
    if (!usuario || !nombre || !password) {
      return res.status(400).json({ ok: false, error: "Completa usuario, nombre y contraseña" });
    }
    const cleanUser = String(usuario).trim();
    const cleanRole = String(rol || "usuario").trim().toLowerCase() === "administrador"
      ? "administrador"
      : "usuario";

    const [exists] = await pool.query(
      "SELECT id FROM usuarios WHERE LOWER(usuario) = LOWER(?) LIMIT 1",
      [cleanUser]
    );
    if (exists.length > 0) {
      return res.status(409).json({ ok: false, error: "Ese nombre de usuario ya existe" });
    }

    const [result] = await pool.query(
      "INSERT INTO usuarios (usuario, nombre, password, rol) VALUES (?, ?, ?, ?)",
      [cleanUser, String(nombre).trim(), hashPassword(password), cleanRole]
    );

    return res.status(201).json({
      ok: true,
      id: result.insertId,
      usuario: { id: result.insertId, usuario: cleanUser, nombre: String(nombre).trim(), rol: cleanRole }
    });
  } catch (err) {
    console.error("Error en POST /api/usuarios:", err);
    return res.status(500).json({ ok: false, error: "Error al crear usuario" });
  }
});

app.delete("/api/usuarios/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = Number(req.params.id);
    if (Number(req.user.id) === userId) {
      return res.status(400).json({ ok: false, error: "No puedes eliminar tu propio usuario activo" });
    }
    await pool.query("DELETE FROM usuarios WHERE id = ?", [userId]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Error en DELETE /api/usuarios/:id:", err);
    return res.status(500).json({ ok: false, error: "Error al eliminar usuario" });
  }
});

// CRUD Clientes
app.post("/api/clientes", requireAuth, async (req, res) => {
  try {
    const { codigo, identificacion, nombre, apellidos, telefono, correo = "", direccion = "" } = req.body || {};
    const [result] = await pool.query(
      "INSERT INTO clientes (codigo, identificacion, nombre, apellidos, telefono, correo, direccion) VALUES (?, ?, ?, ?, ?, ?, ?)",
      [codigo, identificacion, nombre, apellidos, telefono, correo, direccion]
    );
    return res.status(201).json({ ok: true, id: result.insertId });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || "Error al crear cliente" });
  }
});

app.put("/api/clientes/:id", requireAuth, async (req, res) => {
  try {
    const { codigo, identificacion, nombre, apellidos, telefono, correo = "", direccion = "" } = req.body || {};
    await pool.query(
      "UPDATE clientes SET codigo=?, identificacion=?, nombre=?, apellidos=?, telefono=?, correo=?, direccion=? WHERE id=?",
      [codigo, identificacion, nombre, apellidos, telefono, correo, direccion, req.params.id]
    );
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || "Error al actualizar cliente" });
  }
});

app.delete("/api/clientes/:id", requireAuth, async (req, res) => {
  try {
    await pool.query("DELETE FROM clientes WHERE id = ?", [req.params.id]);
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || "Error al eliminar cliente" });
  }
});

// CRUD Proveedores
app.post("/api/proveedores", requireAuth, async (req, res) => {
  try {
    const { codigo, nombre, nit, telefono, correo = "", direccion = "" } = req.body || {};
    const [result] = await pool.query(
      "INSERT INTO proveedores (codigo, nombre, nit, telefono, correo, direccion) VALUES (?, ?, ?, ?, ?, ?)",
      [codigo, nombre, nit, telefono, correo, direccion]
    );
    return res.status(201).json({ ok: true, id: result.insertId });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || "Error al crear proveedor" });
  }
});

app.put("/api/proveedores/:id", requireAuth, async (req, res) => {
  try {
    const { codigo, nombre, nit, telefono, correo = "", direccion = "" } = req.body || {};
    await pool.query(
      "UPDATE proveedores SET codigo=?, nombre=?, nit=?, telefono=?, correo=?, direccion=? WHERE id=?",
      [codigo, nombre, nit, telefono, correo, direccion, req.params.id]
    );
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || "Error al actualizar proveedor" });
  }
});

app.delete("/api/proveedores/:id", requireAuth, async (req, res) => {
  try {
    await pool.query("DELETE FROM proveedores WHERE id = ?", [req.params.id]);
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || "Error al eliminar proveedor" });
  }
});

// CRUD Productos
app.post("/api/productos", requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { codigo, nombre, categoria, proveedor = "", descripcion = "", compra = 0, venta = 0, stock = 0 } = req.body || {};
    const [result] = await conn.query(
      "INSERT INTO productos (codigo, nombre, categoria, proveedor, descripcion, compra, venta, stock) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      [codigo, nombre, categoria, proveedor, descripcion, Number(compra) || 0, Number(venta) || 0, Number(stock) || 0]
    );
    if (Number(stock) > 0) {
      await conn.query(
        "INSERT INTO historial (fecha, productoId, producto, tipo, cantidad, detalle) VALUES (CURDATE(), ?, ?, 'ENTRADA', ?, 'Stock inicial al registrar producto')",
        [result.insertId, nombre, Number(stock)]
      );
    }
    await conn.commit();
    return res.status(201).json({ ok: true, id: result.insertId });
  } catch (err) {
    await conn.rollback();
    return res.status(500).json({ ok: false, error: err.message || "Error al crear producto" });
  } finally {
    conn.release();
  }
});

app.put("/api/productos/:id", requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [prevRows] = await conn.query("SELECT stock, nombre FROM productos WHERE id = ? FOR UPDATE", [req.params.id]);
    const prevStock = prevRows.length ? Number(prevRows[0].stock) : 0;
    const { codigo, nombre, categoria, proveedor = "", descripcion = "", compra = 0, venta = 0, stock = 0 } = req.body || {};
    const nextStock = Number(stock) || 0;

    await conn.query(
      "UPDATE productos SET codigo=?, nombre=?, categoria=?, proveedor=?, descripcion=?, compra=?, venta=?, stock=? WHERE id=?",
      [codigo, nombre, categoria, proveedor, descripcion, Number(compra) || 0, Number(venta) || 0, nextStock, req.params.id]
    );

    const diff = nextStock - prevStock;
    if (diff !== 0) {
      await conn.query(
        "INSERT INTO historial (fecha, productoId, producto, tipo, cantidad, detalle) VALUES (CURDATE(), ?, ?, ?, ?, 'Ajuste manual en edición de producto')",
        [req.params.id, nombre, diff > 0 ? "ENTRADA" : "SALIDA", Math.abs(diff)]
      );
    }

    await conn.commit();
    return res.json({ ok: true });
  } catch (err) {
    await conn.rollback();
    return res.status(500).json({ ok: false, error: err.message || "Error al actualizar producto" });
  } finally {
    conn.release();
  }
});

app.delete("/api/productos/:id", requireAuth, async (req, res) => {
  try {
    await pool.query("DELETE FROM productos WHERE id = ?", [req.params.id]);
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || "Error al eliminar producto" });
  }
});

// Ventas
app.post("/api/ventas", requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { codigo, fecha, clienteId, productoId, cantidad } = req.body || {};
    const qty = Number(cantidad);

    const [cliRows] = await conn.query("SELECT id, nombre, apellidos FROM clientes WHERE id = ?", [clienteId]);
    if (cliRows.length === 0) {
      await conn.rollback();
      return res.status(400).json({ ok: false, error: "Cliente no encontrado" });
    }

    const [prodRows] = await conn.query("SELECT id, nombre, venta, stock FROM productos WHERE id = ? FOR UPDATE", [productoId]);
    if (prodRows.length === 0) {
      await conn.rollback();
      return res.status(400).json({ ok: false, error: "Producto no encontrado" });
    }

    const prod = prodRows[0];
    if (Number(prod.stock) < qty) {
      await conn.rollback();
      return res.status(400).json({ ok: false, error: "Existencias insuficientes" });
    }

    const clienteNombre = `${cliRows[0].nombre} ${cliRows[0].apellidos}`.trim();
    const unitPrice = Number(prod.venta);
    const total = unitPrice * qty;

    const [ventaRes] = await conn.query(
      "INSERT INTO ventas (codigo, fecha, clienteId, cliente, productoId, producto, cantidad, precio, total) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      [codigo, fecha, cliRows[0].id, clienteNombre, prod.id, prod.nombre, qty, unitPrice, total]
    );

    await conn.query("UPDATE productos SET stock = stock - ? WHERE id = ?", [qty, prod.id]);
    await conn.query(
      "INSERT INTO historial (fecha, productoId, producto, tipo, cantidad, detalle) VALUES (?, ?, ?, 'SALIDA', ?, ?)",
      [fecha, prod.id, prod.nombre, qty, `Venta ${codigo} - ${clienteNombre}`]
    );

    await conn.commit();
    return res.status(201).json({ ok: true, id: ventaRes.insertId });
  } catch (err) {
    await conn.rollback();
    return res.status(500).json({ ok: false, error: err.message || "Error al registrar venta" });
  } finally {
    conn.release();
  }
});

app.delete("/api/ventas/:id", requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.query("SELECT * FROM ventas WHERE id = ? FOR UPDATE", [req.params.id]);
    if (rows.length > 0) {
      const venta = rows[0];
      await conn.query("UPDATE productos SET stock = stock + ? WHERE id = ?", [Number(venta.cantidad), venta.productoId]);
      await conn.query(
        "INSERT INTO historial (fecha, productoId, producto, tipo, cantidad, detalle) VALUES (CURDATE(), ?, ?, 'ENTRADA', ?, ?)",
        [venta.productoId, venta.producto, Number(venta.cantidad), `Anulación/eliminación de venta ${venta.codigo}`]
      );
      await conn.query("DELETE FROM ventas WHERE id = ?", [req.params.id]);
    }
    await conn.commit();
    return res.json({ ok: true });
  } catch (err) {
    await conn.rollback();
    return res.status(500).json({ ok: false, error: err.message || "Error al eliminar venta" });
  } finally {
    conn.release();
  }
});

app.use((req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

ensureTables()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Servidor CELFRANK corriendo en http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Error inicializando tablas en MySQL:", err);
    process.exit(1);
  });
