import express from "express";
import authRoutes from "./routes/auth";
import {authMiddleware} from "./middleware/auth";

const app = express();

app.use(express.json());

// API route
app.use("/api", authRoutes);

// example protected route
app.get("/api/me", authMiddleware, (req, res) => {
    // authMiddleware attaches req.user
    // @ts-ignore
    res.json({user: req.user});
});

app.listen(3000, () => {
    console.log("Server is running on port 3000");
});
