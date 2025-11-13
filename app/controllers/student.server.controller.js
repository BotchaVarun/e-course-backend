const mongoose = require('mongoose');
const Student = mongoose.model('Student');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const config = require('../../config/config');
const jwtExpirySeconds = 300;
const jwtKey = config.secretKey;

// Utility for extracting detailed and user-friendly error messages
const getErrorMessage = function(err) {
  let message = '';
  if (err.code) {
    switch (err.code) {
      case 11000: case 11001:
        message = 'Student number already exists';
        break;
      default:
        message = 'Something went wrong';
    }
  } else if (err.errors) {
    for (const errName in err.errors) {
      if (err.errors[errName].message) message = err.errors[errName].message;
    }
  }
  return message || 'Unknown server error';
};

// CREATE student (hash password before save)
exports.create = async function (req, res) {
  try {
    // ✅ Hash the password if provided
    // if (req.body.password) {
    //   req.body.password = await bcrypt.hash(req.body.password, 10);
    // }

    // ✅ Create and save new student
    const student = new Student(req.body);
    await student.save();

    // ✅ Respond with created student (omit password for security)
    const studentResponse = student.toObject();
    delete studentResponse.password;
    res.status(201).json(studentResponse);

  } catch (err) {
    console.error("Create Error:", err);
    res.status(400).json({ message: getErrorMessage(err) });
  }
};

// LIST all students
exports.list = async function(req, res) {
  try {
    const students = await Student.find({});
    res.json(students);
  } catch (err) {
    res.status(400).json({ message: getErrorMessage(err) });
  }
};

// READ a student (middleware must set req.student)
exports.read = function(req, res) {
  res.json(req.student);
};

// Mongoose param middleware to fetch student by studentNumber
exports.userByID = async function(req, res, next, id) {
  try {
    const student = await Student.findOne({ studentNumber: id });
    if (!student) {
      return res.status(404).json({ message: 'Student not found' });
    }
    req.student = student;
    next();
  } catch (err) {
    res.status(400).json({ message: getErrorMessage(err) });
  }
};

// UPDATE student by studentNumber (hash password if changing)
exports.updateStudent = async function(req, res) {
  try {
    if (req.body.password) {
      req.body.password = await bcrypt.hash(req.body.password, 10);
    }
    const student = await Student.findOneAndUpdate(
      { studentNumber: req.student.studentNumber },
      req.body,
      { new: true }
    );
    if (!student) {
      return res.status(404).json({ message: 'Student not found' });
    }
    res.json(student);
  } catch (err) {
    res.status(400).json({ message: getErrorMessage(err) });
  }
};

// DELETE student by studentNumber
exports.deleteStudent = async function(req, res) {
  try {
    const student = await Student.findOneAndRemove({ studentNumber: req.student.studentNumber });
    if (!student) {
      return res.status(404).json({ message: 'Student not found' });
    }
    res.json(student);
  } catch (err) {
    res.status(400).json({ message: getErrorMessage(err) });
  }
};

// AUTHENTICATE & login
// AUTHENTICATE & login
exports.authenticate = async (req, res) => {
  try {
    console.log("🔹 Incoming body:", req.body);
    const { studentNumber, password } = req.body.auth;

    const student = await Student.findOne({ studentNumber });
    console.log("🔹 Found student:", student ? student.studentNumber : null);

    if (!student) {
      console.log("❌ Student not found");
      return res.status(401).json({ status: "error", message: "Invalid student number or password" });
    }

    const passwordMatch = await student.authenticate(password);
    console.log("🔹 Password match:", passwordMatch);

    if (!passwordMatch) {
      console.log("❌ Password mismatch for:", studentNumber);
      return res.status(401).json({ status: "error", message: "Invalid student number or password" });
    }

    // Create JWT
    const token = jwt.sign(
      { id: student._id, studentNumber: student.studentNumber },
      jwtKey,
      { algorithm: "HS256", expiresIn: jwtExpirySeconds }
    );

    res.cookie("token", token, {
      maxAge: jwtExpirySeconds * 1000,
      httpOnly: true,
      sameSite: "lax",
    });

    console.log("✅ Login successful for:", student.studentNumber);

    const safeStudent = student.toObject();
    delete safeStudent.password;
    res.status(200).send({ screen: student.studentNumber, student: safeStudent });
  } catch (err) {
    console.error("❌ Authentication Error:", err);
    res.status(500).json({ message: "Authentication error" });
  }
};

// WELCOME page (protected)
exports.welcome = (req, res) => {
  const token = req.cookies.token;
  if (!token) return res.status(401).end();
  try {
    const payload = jwt.verify(token, jwtKey);
    res.send(`${payload.studentNumber}`);
  } catch (e) {
    if (e instanceof jwt.JsonWebTokenError) return res.status(401).end();
    return res.status(400).end();
  }
};

// SIGNOUT
exports.signout = (req, res) => {
  res.clearCookie('token');
  res.status(200).json({ message: "signed out" });
};

// See if signed in (protected check)
exports.isSignedIn = (req, res) => {
  const token = req.cookies.token;
  if (!token) return res.send({ screen: 'auth' }).end();
  try {
    const payload = jwt.verify(token, jwtKey);
    res.status(200).send({ screen: payload.studentNumber });
  } catch (e) {
    if (e instanceof jwt.JsonWebTokenError) return res.status(401).end();
    return res.status(400).end();
  }
};

// Middleware to require JWT for protected routes
exports.requiresLogin = (req, res, next) => {
  const token = req.cookies.token;
  if (!token) return res.send({ screen: 'auth' }).end();
  try {
    const payload = jwt.verify(token, jwtKey);
    req.studentNumber = payload.studentNumber;
    next();
  } catch (e) {
    if (e instanceof jwt.JsonWebTokenError) return res.status(401).end();
    return res.status(400).end();
  }
};
