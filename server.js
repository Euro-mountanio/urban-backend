// server.js
import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import multer from "multer";
import { v4 as uuidv4 } from "uuid";
import admin from "firebase-admin";

const app = express();
app.use(cors());
app.use(express.json());

// Firebase Admin setup
if (!process.env.FIREBASE_CREDENTIALS) {
  throw new Error("Missing FIREBASE_CREDENTIALS environment variable");
}

admin.initializeApp({
  credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_CREDENTIALS)),
  storageBucket: "gs://urban-be8d6.firebasestorage.app", // <-- your Firebase bucket name
});

const db = admin.firestore();
const bucket = admin.storage().bucket();

// JWT secret
const SECRET_KEY = process.env.JWT_SECRET || "super-secret-key";

// Multer for file uploads
const upload = multer({ storage: multer.memoryStorage() });

// ------------------ Helper Functions ------------------
const createToken = (user) =>
  jwt.sign({ sub: user.username, id: user.id }, SECRET_KEY, { expiresIn: "30m" });

// ------------------ AUTH ROUTES ------------------
app.post("/auth/register", async (req, res) => {
  try {
    const { email, username, password, full_name, phone, is_agent } = req.body;

    const userSnap = await db.collection("users").where("username", "==", username).get();
    if (!userSnap.empty) return res.status(400).json({ error: "Username taken" });

    const emailSnap = await db.collection("users").where("email", "==", email).get();
    if (!emailSnap.empty) return res.status(400).json({ error: "Email already registered" });

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUserRef = db.collection("users").doc();
    const userData = {
      id: newUserRef.id,
      email,
      username,
      hashed_password: hashedPassword,
      full_name,
      phone,
      is_agent: is_agent || false,
      is_active: true,
      created_at: admin.firestore.FieldValue.serverTimestamp(),
    };
    await newUserRef.set(userData);

    res.json(userData);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    const snap = await db.collection("users").where("username", "==", username).limit(1).get();
    if (snap.empty) return res.status(401).json({ error: "Invalid credentials" });

    const user = snap.docs[0].data();
    const valid = await bcrypt.compare(password, user.hashed_password);
    if (!valid) return res.status(401).json({ error: "Invalid credentials" });

    const token = createToken(user);
    res.json({ access_token: token, token_type: "bearer" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ------------------ AUTH MIDDLEWARE ------------------
const authMiddleware = async (req, res, next) => {
  const header = req.headers["authorization"];
  if (!header) return res.status(401).json({ error: "Missing token" });
  try {
    const token = header.split(" ")[1];
    req.user = jwt.verify(token, SECRET_KEY);
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid token" });
  }
};

// ------------------ PROPERTY ROUTES ------------------
app.post("/properties", authMiddleware, async (req, res) => {
  try {
    const data = req.body;
    const propertyRef = db.collection("properties").doc();
    const property = {
      ...data,
      id: propertyRef.id,
      owner_id: req.user.id,
      created_at: admin.firestore.FieldValue.serverTimestamp(),
      updated_at: admin.firestore.FieldValue.serverTimestamp(),
      is_active: true,
      images: [],
      videos: [],
    };
    await propertyRef.set(property);
    res.json(property);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/properties", async (req, res) => {
  try {
    const snap = await db.collection("properties").where("is_active", "==", true).limit(50).get();
    const properties = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    res.json(properties);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ------------------ 360 VIDEO UPLOAD ------------------
app.post("/properties/:id/upload360", authMiddleware, upload.single("video"), async (req, res) => {
  try {
    const propertyId = req.params.id;
    const file = req.file;
    if (!file) return res.status(400).json({ error: "No file uploaded" });

    const filename = `360videos/${propertyId}/${uuidv4()}-${file.originalname}`;
    const blob = bucket.file(filename);

    const stream = blob.createWriteStream({ metadata: { contentType: file.mimetype } });

    stream.on("error", (err) => res.status(500).json({ error: err.message }));

    stream.on("finish", async () => {
      await blob.makePublic();
      const videoUrl = `https://storage.googleapis.com/${bucket.name}/${filename}`;

      const propRef = db.collection("properties").doc(propertyId);
      await propRef.update({ videos: admin.firestore.FieldValue.arrayUnion(videoUrl) });

      res.json({ message: "Video uploaded", url: videoUrl });
    });

    stream.end(file.buffer);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ------------------ INQUIRIES ------------------
app.post("/inquiries", async (req, res) => {
  try {
    const inquiryRef = db.collection("inquiries").doc();
    const inquiry = {
      ...req.body,
      id: inquiryRef.id,
      created_at: admin.firestore.FieldValue.serverTimestamp(),
      status: "pending",
    };
    await inquiryRef.set(inquiry);
    res.json(inquiry);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ------------------ HEALTH CHECK ------------------
app.get("/health", (req, res) => {
  res.json({ status: "healthy", db: "Firestore" });
});

// ------------------ START SERVER ------------------
const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
