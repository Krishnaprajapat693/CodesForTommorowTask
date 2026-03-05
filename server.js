import express from "express";
import dotenv from "dotenv";
import mongoose from "mongoose";
import User from "./models/User.js";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";

dotenv.config();
const app = express();
app.use(express.json());


mongoose.connect(process.env.MONGO_URI)
.then(() => console.log("Connected to MongoDB"))
.catch((err) => console.error("Failed to connect to MongoDB", err));



//token generation
const generateAccessToken = (user) => {
    return jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "1m" });
};

const generateRefreshToken = (user) => {
    return jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "7d" });
};


//register route
app.post("/register", async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = new User({ email, password });
        await user.save();
        res.status(201).json({ message: "User registered successfully" });
    } catch (err) {
        res.status(500).json({ error: "Failed to register user" });
    }
});


//login route
app.post("/login", async (req, res) => {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (user && await bcrypt.compare(password, user.password)) {
        const accessToken = generateAccessToken(user);
        const refreshToken = generateRefreshToken(user);

        user.refreshToken = refreshToken;
        await user.save();
        res.json({ accessToken, refreshToken });

    } else {
        res.status(400).json({ error: "Invalid email or password" });
    }
}

//refresh token route
app.post("/refresh-token", async (req, res) => {
    const { token } = req.body;
    if (!token) {
        return res.status(401).json({ error: "No token provided" });
    }

    const user = await User.findOne({ refreshToken: token });
    if (!user) {
        return res.status(403).json({ error: "Invalid refresh token" });
    }

    try {
        const payload = jwt.verify(token, process.env.REFRESH_TOKEN_SECRET);

        const newAccessToken = generateAccessToken({_id: payload.id });
        res.json({ accessToken: newAccessToken });
    } catch (err) {
        res.status(403).json({ error: "Invalid refresh token" });
    }
}

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});