const express = require("express");
const bcrypt = require("bcryptjs");
const mongoose = require("mongoose");
const cookieParser = require("cookie-parser");
const csrf = require("csurf");
const jwt = require("jsonwebtoken");
const User = require("./model/user.model.js");

const app = express();
const JWT_SECRET = "SUPER_SECRET_KEY";
const TOKEN_EXPIRY = "10m";

// ================= DATABASE =================
mongoose.connect("mongodb://127.0.0.1:27017/user_database")
  .then(() => console.log("DB Connected"))
  .catch(err => console.log(err));

// ================= MIDDLEWARE =================
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static("public"));
app.use(cookieParser());

app.set("view engine", "ejs");

// ================= CSRF =================
const csrfProtection = csrf({ cookie: true });
app.use(csrfProtection);
app.use((req, res, next) => {
  res.locals.csrfToken = req.csrfToken();
  next();
});

// ================= JWT VERIFY =================
const verifyJWT = (req, res, next) => {
  try {
    const token = req.cookies.token;
    if (!token) return res.redirect("/login");

    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.clearCookie("token");
    res.redirect("/login");
  }
};

// ================= ROLE CHECK =================
const verifyRole = (role) => {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) {
      return res.status(403).send("Access Denied");
    }
    next();
  };
};

// ================= ROUTES =================

// Home Redirect
app.get("/", (req, res) => res.redirect("/login"));

// ================= REGISTER =================
app.get("/register", (req, res) => {
  res.render("register");
});

app.post("/register", async (req, res) => {
  try {
    const { username, useremail, userpassword } = req.body;

    const exists = await User.findOne({ useremail });
    if (exists) return res.send("User already exists");

    const hashedPassword = await bcrypt.hash(userpassword, 10);

    await User.create({
      username,
      useremail,
      userpassword: hashedPassword,
      role: "user"
    });

    res.redirect("/login");

  } catch (err) {
    res.send("Server Error");
  }
});

// ================= LOGIN =================
app.get("/login", (req, res) => {
  res.render("login");
});

app.post("/login", async (req, res) => {
  try {
    const { useremail, userpassword } = req.body;

    const user = await User.findOne({ useremail });
    if (!user) return res.send("User not found");

    const isMatch = await bcrypt.compare(userpassword, user.userpassword);
    if (!isMatch) return res.send("Incorrect password");

    const token = jwt.sign(
      { id: user._id, role: user.role },
      JWT_SECRET,
      { expiresIn: TOKEN_EXPIRY }
    );

    res.cookie("token", token, {
      httpOnly: true,
      sameSite: "strict",
      maxAge: 10 * 60 * 1000
    });

    // Role-based redirect
    if (user.role === "admin") {
      return res.redirect("/admin");
    } else {
      return res.redirect("/home");
    }

  } catch (err) {
    res.send("Server Error");
  }
});

// ================= USER HOME =================
app.get("/home", verifyJWT, async (req, res) => {
  if (req.user.role === "admin") {
    return res.redirect("/admin");
  }

  const user = await User.findById(req.user.id).select("-userpassword");
  res.render("home", { user });
});

// ================= ADMIN PAGE =================
app.get("/admin", verifyJWT, verifyRole("admin"), async (req, res) => {
  const user = await User.findById(req.user.id).select("-userpassword");
  res.render("admin", { user });
});

// ================= LOGOUT =================
app.post("/logout", verifyJWT, (req, res) => {
  res.clearCookie("token");
  res.redirect("/login");
});

// ================= SERVER =================
app.listen(3000, () =>
  console.log("Server running on http://localhost:3000")
);