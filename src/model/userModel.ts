// userModel.ts
import mongoose, { Document, Schema } from 'mongoose'
import bcrypt from 'bcryptjs'
import jwt from 'jsonwebtoken'

// Define an interface for the User document
export interface IUser extends Document {
    username: string
    email: string
    password: string
    createdAt: Date
    updatedAt: Date
    matchPassword(enteredPassword: string): Promise<boolean>
    generateAuthToken(): string
}

// Define the User Schema
const userSchema: Schema<IUser> = new mongoose.Schema(
    {
        username: {
            type: String,
            required: [true, 'Please add a username'],
            unique: true,
            trim: true
        },
        email: {
            type: String,
            required: [true, 'Please add an email'],
            unique: true,
            trim: true,
            match: [
                /^(([^<>()[\]\\.,;:\s@"]+(\.[^<>()[\]\\.,;:\s@"]+)*)|(".+"))@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\])|(([a-zA-Z\-0-9]+\.)+[a-zA-Z]{2,}))$/,
                'Please enter a valid email'
            ]
        },
        password: {
            type: String,
            required: [true, 'Please add a password'],
            minlength: [6, 'Password must be at least 6 characters']
        }
    },
    {
        timestamps: true // Adds createdAt and updatedAt fields automatically
    }
)

// Hash password before saving to the database
userSchema.pre<IUser>('save', async function (next) {
    // Only hash if the password has been modified (or is new)
    if (!this.isModified('password')) {
        return next()
    }
    // Generate a salt and hash the password
    const salt = await bcrypt.genSalt(10)
    if (typeof bcrypt.hash !== 'function') {
        return next(new Error('bcrypt.hash is not a function'))
    }
    this.password = await bcrypt.hash(this.password, salt)
    next()
})

// Method to compare entered password with hashed password
userSchema.methods.matchPassword = async function (enteredPassword: string): Promise<boolean> {
    try {
        if (!bcrypt || typeof bcrypt.compare !== 'function') {
            throw new Error('bcrypt is not properly imported or initialized.')
        }
        return await bcrypt.compare(enteredPassword, this.password)
    } catch {
        // Optionally log the error here
        return false
    }
}

// Method to generate JWT token
userSchema.methods.generateAuthToken = function (): string {
    // Ensure JWT_SECRET is defined and typed as string
    const jwtSecret = process.env.JWT_SECRET as string
    if (!jwtSecret) {
        throw new Error('JWT_SECRET is not defined in environment variables.')
    }
    return jwt.sign({ id: this._id }, jwtSecret, {
        expiresIn: '1h' // Token expires in 1 hour
    })
}

const User = mongoose.model<IUser>('User', userSchema)

export default User // Use default export
