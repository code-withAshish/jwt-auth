import express from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import {v4 as uuidv4} from "uuid";

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || "thisissecretforwebtoken";
const JWT_EXPIRY = "1h";

type User = {
    id: string;
    email: string;
    passwordHash: string;
    name?: string;
};

const users = new Map<string, User>();

router.post("/signup", async (req, res) => {
    const {email, password, name} = req.body;
    if (!email || !password) {
        return res.status(400).json({error: "email and password required"});
    }
    const normalized = String(email).toLowerCase();
    for (const u of users.values()) {
        if (u.email === normalized) {
            return res.status(409).json({error: "user already exists"});
        }
    }
    const passwordHash = await bcrypt.hash(password, 10);
    const user: User = {
        id: uuidv4(),
        email: normalized,
        passwordHash, name
    };
    users.set(user.id, user);

    const token = jwt.sign({
        sub: user.id,
        email: user.email
    }, JWT_SECRET, {
        expiresIn: JWT_EXPIRY,
    });
    res
        .status(201)
        .json({
            token, user: {
                id: user.id,
                email: user.email,
                name: user.name
            }
        });
});

router.post("/login", async (req, res) => {
    const {email, password} = req.body;
    if (!email || !password)
        return res.status(400).json({error: "email and password required"});

    const normalized = String(email).toLowerCase();

    const user = Array.from(users.values()).find((u) => u.email === normalized);

    if (!user)
        return res.status(401).json({error: "invalid credentials"});

    const ok = await bcrypt.compare(password, user.passwordHash);

    if (!ok)
        return res.status(401).json({error: "invalid credentials"});

    const token = jwt.sign({sub: user.id, email: user.email}, JWT_SECRET, {
        expiresIn: JWT_EXPIRY,
    });

    res.json({
        token,
        user: {
            id: user.id,
            email: user.email,
            name: user.name
        },
    });
});

export default router;
