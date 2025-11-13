// models/student.model.js

const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

const saltRounds = 10;
const Schema = mongoose.Schema;

const StudentSchema = new Schema({
  studentNumber: { type: String, unique: true, required: true },
  firstName: { type: String, required: true },
  lastName: { type: String },
  password: { type: String, required: true },
  program: { type: String },
  address: { type: String },
  city: { type: String },
  phoneNumber: { type: String },
  email: { type: String }
});

// Virtual full name
StudentSchema.virtual('fullName')
  .get(function () {
    return this.firstName + ' ' + this.lastName;
  })
  .set(function (fullName) {
    const splitName = fullName.split(' ');
    this.firstName = splitName[0] || '';
    this.lastName = splitName[1] || '';
  });

// ✅ Hash password before save
StudentSchema.pre('save', async function (next) {
  if (this.isModified('password')) {
    this.password = await bcrypt.hash(this.password, saltRounds);
  }
  next();
});

// ✅ Method to compare passwords correctly
StudentSchema.methods.authenticate = async function (enteredPassword) {
  return await bcrypt.compare(enteredPassword, this.password);
};

// Configure JSON output
StudentSchema.set('toJSON', {
  getters: true,
  virtuals: true,
});

mongoose.model('Student', StudentSchema);
