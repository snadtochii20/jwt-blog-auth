import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import jwt from "jsonwebtoken";
import rateLimit from "express-rate-limit";
import argon2 from "argon2";
import { pool, initDB } from "./db.js";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

// Головна сторінка для перевірки в браузері
app.get("/", (req, res) => {
  res.json({
    message: "JWT Blog Auth API is running",
    endpoints: {
      register: "POST /auth/register",
      login: "POST /auth/login",
      refresh: "POST /auth/refresh",
      logout: "POST /auth/logout",
      me: "GET /auth/me",
      profile: "PUT /auth/profile",
      changePassword: "PATCH /auth/change-password",
      adminUsers: "GET /admin/users"
    }
  });
});

// Rate limiting для захисту від частих запитів
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: {
    error: "Too many requests. Try again later."
  }
});

// Генерація access token
function generateAccessToken(user) {
  return jwt.sign(
    {
      id: user.id,
      email: user.email,
      role: user.role
    },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: "15m" }
  );
}

// Генерація refresh token
function generateRefreshToken(user) {
  return jwt.sign(
    {
      id: user.id,
      email: user.email,
      role: user.role
    },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: "7d" }
  );
}

// Перевірка складності пароля
function validatePassword(password) {
  const hasMinLength = password.length >= 8;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);

  return hasMinLength && hasUpper && hasLower && hasDigit;
}

// Middleware для перевірки access token
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({
      error: "Authorization header required"
    });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).json({
      error: "Bearer token required"
    });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_ACCESS_SECRET);
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({
      error: "Invalid or expired access token"
    });
  }
}

// Middleware для admin
function adminMiddleware(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({
      error: "Admin access required"
    });
  }

  next();
}

// Реєстрація
app.post("/auth/register", authLimiter, async (req, res) => {
  try {
    const { username, email, password, role, bio, avatarUrl } = req.body;

    if (!username || !email || !password || !role) {
      return res.status(400).json({
        error: "username, email, password and role are required"
      });
    }

    if (!["author", "reader", "admin"].includes(role)) {
      return res.status(400).json({
        error: "Role must be author, reader or admin"
      });
    }

    if (!validatePassword(password)) {
      return res.status(400).json({
        error: "Password must contain minimum 8 characters, uppercase, lowercase and digit"
      });
    }

    const userExists = await pool.query(
      "SELECT id FROM users WHERE email = $1",
      [email]
    );

    if (userExists.rows.length > 0) {
      return res.status(409).json({
        error: "Email already registered"
      });
    }

    const passwordHash = await argon2.hash(password);

    const result = await pool.query(
      `
      INSERT INTO users (username, email, password_hash, role, bio, avatar_url)
      VALUES ($1, $2, $3, $4, $5, $6)
      RETURNING id, username, email, role, bio, avatar_url, created_at
      `,
      [username, email, passwordHash, role, bio || null, avatarUrl || null]
    );

    res.status(201).json({
      message: "User registered successfully",
      user: result.rows[0]
    });
  } catch (error) {
    console.error("Register error:", error);
    res.status(500).json({
      error: "Registration error"
    });
  }
});

// Логін
app.post("/auth/login", authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    const result = await pool.query(
      "SELECT * FROM users WHERE email = $1",
      [email]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        error: "Invalid email or password"
      });
    }

    const user = result.rows[0];

    const isPasswordValid = await argon2.verify(
      user.password_hash,
      password
    );

    if (!isPasswordValid) {
      return res.status(401).json({
        error: "Invalid email or password"
      });
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    await pool.query(
      "INSERT INTO refresh_tokens (user_id, token) VALUES ($1, $2)",
      [user.id, refreshToken]
    );

    res.json({
      message: "Login successful",
      accessToken,
      refreshToken
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      error: "Login error"
    });
  }
});

// Оновлення access token
app.post("/auth/refresh", async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({
        error: "Refresh token required"
      });
    }

    const tokenResult = await pool.query(
      "SELECT * FROM refresh_tokens WHERE token = $1",
      [refreshToken]
    );

    if (tokenResult.rows.length === 0) {
      return res.status(403).json({
        error: "Refresh token not found"
      });
    }

    const decoded = jwt.verify(
      refreshToken,
      process.env.JWT_REFRESH_SECRET
    );

    const userResult = await pool.query(
      "SELECT id, email, role FROM users WHERE id = $1",
      [decoded.id]
    );

    if (userResult.rows.length === 0) {
      return res.status(404).json({
        error: "User not found"
      });
    }

    const newAccessToken = generateAccessToken(userResult.rows[0]);

    res.json({
      message: "Access token refreshed",
      accessToken: newAccessToken
    });
  } catch (error) {
    console.error("Refresh error:", error);
    res.status(403).json({
      error: "Invalid refresh token"
    });
  }
});

// Logout
app.post("/auth/logout", async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({
        error: "Refresh token required"
      });
    }

    await pool.query(
      "DELETE FROM refresh_tokens WHERE token = $1",
      [refreshToken]
    );

    res.json({
      message: "Logged out successfully"
    });
  } catch (error) {
    console.error("Logout error:", error);
    res.status(500).json({
      error: "Logout error"
    });
  }
});

// Поточний користувач
app.get("/auth/me", authMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `
      SELECT id, username, email, role, bio, avatar_url, created_at
      FROM users
      WHERE id = $1
      `,
      [req.user.id]
    );

    res.json({
      user: result.rows[0]
    });
  } catch (error) {
    console.error("Me error:", error);
    res.status(500).json({
      error: "User info error"
    });
  }
});

// Оновлення профілю
app.put("/auth/profile", authMiddleware, async (req, res) => {
  try {
    const { username, bio, avatarUrl } = req.body;

    const result = await pool.query(
      `
      UPDATE users
      SET username = COALESCE($1, username),
          bio = COALESCE($2, bio),
          avatar_url = COALESCE($3, avatar_url)
      WHERE id = $4
      RETURNING id, username, email, role, bio, avatar_url
      `,
      [username, bio, avatarUrl, req.user.id]
    );

    res.json({
      message: "Profile updated",
      user: result.rows[0]
    });
  } catch (error) {
    console.error("Profile error:", error);
    res.status(500).json({
      error: "Profile update error"
    });
  }
});

// Зміна пароля
app.patch("/auth/change-password", authMiddleware, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;

    if (!oldPassword || !newPassword) {
      return res.status(400).json({
        error: "oldPassword and newPassword required"
      });
    }

    if (!validatePassword(newPassword)) {
      return res.status(400).json({
        error: "New password must contain minimum 8 characters, uppercase, lowercase and digit"
      });
    }

    const result = await pool.query(
      "SELECT * FROM users WHERE id = $1",
      [req.user.id]
    );

    const user = result.rows[0];

    const validOldPassword = await argon2.verify(
      user.password_hash,
      oldPassword
    );

    if (!validOldPassword) {
      return res.status(401).json({
        error: "Old password is incorrect"
      });
    }

    const newHash = await argon2.hash(newPassword);

    await pool.query(
      "UPDATE users SET password_hash = $1 WHERE id = $2",
      [newHash, req.user.id]
    );

    res.json({
      message: "Password changed successfully"
    });
  } catch (error) {
    console.error("Change password error:", error);
    res.status(500).json({
      error: "Change password error"
    });
  }
});

// Admin endpoint
app.get("/admin/users", authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      `
      SELECT id, username, email, role, bio, avatar_url, created_at
      FROM users
      ORDER BY id
      `
    );

    res.json({
      users: result.rows
    });
  } catch (error) {
    console.error("Admin users error:", error);
    res.status(500).json({
      error: "Admin users error"
    });
  }
});

// Запуск сервера
initDB()
  .then(() => {
    app.listen(PORT, () => {
      console.log("Database initialized");
      console.log(`Server started on http://localhost:${PORT}`);
    });
  })
  .catch((error) => {
    console.error("DB init error:", error);
  });