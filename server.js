import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { email, z } from "zod";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

dotenv.config();

const taskSchema = z.object({
  title: z.string().min(1, "title is not empty").max(100, "too long"),
  status: z
    .enum(["pending", "in-progress", "completed"])
    .optional()
    .default("pending"),
  priority: z.enum(["low", "medium", "heigh"]).optional().default("medium"),
  assignee: z.string().optional().default("Unassigned"),
});

const updateScema = taskSchema.partial();

// ===== Users (in-memory — resets on restart) =====

let users = [];

let nextUserId = 1;

const registerSchema = z.object({
  email: z.string().email("must be valid email"),
  password: z.string().min(6, "Password must be atleast 6 character"),
  name: z.string().min(1, "name is required"),
});

const loginSchema = z.object({
  email: z.string().email("Must be a valid email"),
  password: z.string().min(1, "Password is required"),
});

// ===== In-memory data (we'll replace with a database on Day 5/6) =====
let tasks = [
  {
    id: 1,
    title: "Design UI",
    status: "pending",
    priority: "high",
    assignee: "Alice",
  },
  {
    id: 2,
    title: "Write Tests",
    status: "completed",
    priority: "medium",
    assignee: "Bob",
  },
  {
    id: 3,
    title: "Fix Bugs",
    status: "pending",
    priority: "low",
    assignee: "Alice",
  },
  {
    id: 4,
    title: "Deploy App",
    status: "in-progress",
    priority: "high",
    assignee: "Charlie",
  },
  {
    id: 5,
    title: "Code Review",
    status: "completed",
    priority: "medium",
    assignee: "Bob",
  },
];

let nextId = 6;

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware — we'll learn about these in Hour 3
app.use(cors());
app.use(express.json());

app.use((req, res, next) => {
  const start = Date.now();
  res.on("finish", () => {
    const duration = Date.now() - start;
    console.log(`${req.method} ${req.path} ${res.statusCode} - ${duration} ms`);
  });

  next();
});

const requireAuth = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "No token provided" });
  }
  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

// First route — just to confirm it works
app.get("/", (req, res) => {
  res.json({ message: "Express Task API is running" });
});

// end point 1 list all task

app.get("/tasks",requireAuth, (req, res) => {
  res.json(tasks);
});

// end point 2 get one task by id

app.get("/tasks/:id",requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const task = tasks.find((t) => t.id === id);

  if (!task) {
    return res.status(404).json({ error: "task not found" });
  }

  res.json(task);
});

// ===== Endpoint 3: Create a task (with validation) =====

app.post("/tasks", requireAuth,(req, res) => {
  const result = taskSchema.safeParse(req.body);

  if (!result.success) {
    return res.status(400).json({
      error: "validation falled",
      default: result.error.flatten().fieldErrors,
    });
  }

  const newTask = { id: nextId++, ...result.data };

  tasks = [...tasks, newTask];
  res.status(201).json(newTask);
});

// end point 4 update a task

app.patch("/tasks/:id",requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const taskIndex = tasks.findIndex((t) => t.id === id);

  if (taskIndex === -1) {
    return res.status(404).json({ error: "Task not found" });
  }

  const result = updateScema.safeParse(req.body);

  if (!result.success) {
    return res.status(400).json({
      error: "Validation failed",
      details: result.error.issues.map((issue) => ({
        field: issue.path.join(".") || "(root)",
        message: issue.message,
      })),
    });
  }

  const updateTasks = { ...tasks[taskIndex], ...result.data, id };

  tasks = tasks.map(t => t.id === id ? updateTasks : t);
  res.json(updateTasks);
});

// ===== Endpoint 5: Delete a task =====

app.delete("/tasks/:id", requireAuth,(req, res) => {
  const id = parseInt(req.params.id, 10);
  const exist = tasks.some((t) => t.id === id);

  if (!exist) {
    return res.status(404).json({ error: "task not found" });
  }

  tasks = tasks.filter((t) => t.id !== id);

  res.status(204).send();
});

// endpoint 7 register user

app.post("/register", async (req, res) => {
  const result = registerSchema.safeParse(req.body);

  if (!result.success) {
    return res.status(400).json({
      error: "validation failed",
      details: result.error.issues.map((issue) => ({
        field: issue.path.join(".") || "(root)",
        message: issue.message,
      })),
    });
  }

  const { email, password, name } = result.data;

  //  check if user is allready exist

  const existingUsers = users.find((u) => u.email === email);

  if (existingUsers) {
    return res.status(409).json({
      error: "Email allready resgistered ",
    });
  }

  // Hash the password (10 = salt rounds, the work factor)

  const hasedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: nextUserId,
    email,
    name,
    password: hasedPassword,
  };

  users = [...users, newUser];

  // Return the user WITHOUT the password

  res.status(201).json({
    email: newUser.email,
    id: newUser.id,
    name: newUser.name,
  });
});

// login user

app.post("/login", async (req, res) => {
  const result = loginSchema.safeParse(req.body);
  if (!result.success) {
    return res.status(400).json({
      error: "Validation failed",
      details: result.error.issues.map((issue) => ({
        field: issue.path.join(".") || "(root)",
        message: issue.message,
      })),
    });
  }

  const { email, password } = result.data;
  // Step 1 — find the user
  const user = users.find((u) => u.email === email);
  if (!user) {
    return res.status(401).json({ error: "Invalid email or password" });
  }
  // Step 2 — check the password
  const passwordMatch = await bcrypt.compare(password, user.password);

  if (!passwordMatch) {
    return res.status(401).json({ error: "Invalid email or password" });
  }

  // Step 3 — create and sign the JWT

  const token = jwt.sign(
    { userId: user.id, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: "24h" },
  );

  res.json({
    message: "Login successful",
    token,
    user: { id: user.id, email: user.email, name: user.name },
  });
});

// TEMP — delete after viewing
app.get("/debug/users", (req, res) => {
  res.json(users);
});

// ===== 404 handler — must come AFTER all routes =====

app.use((req, res) => {
  res.status(404).json({
    error: "Request not found",
    path: req.path,
    method: req.method,
  });
});

// ===== Global error handler — must come LAST, after 404 =====

app.use((err, req, res, next) => {
  console.error(`Error ${err.message}`);
  res.status(err.status || 500).json({
    error: err.message || "internal server error",
  });
});

// Start the server
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
