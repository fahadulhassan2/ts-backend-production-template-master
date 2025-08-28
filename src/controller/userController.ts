// userController.ts
import { NextFunction, Request, Response } from 'express'
import jwt from 'jsonwebtoken'
import mongoose from 'mongoose'

// Assuming these utility files exist at the specified paths
import httpResponse from '../util/httpResponse'
import responseMessage from '../constant/responseMessage'
import httpError from '../util/httpError'
// import quicker from '../util/quicker'; // Only include if actually used, removed from this example as it wasn't used in login/register logic
import User from '../model/userModel' // Import User from the separate model file

// Helper function to generate JWT token
const generateToken = (id: mongoose.Types.ObjectId): string => {
    const jwtSecret = process.env.JWT_SECRET as string // Type assertion for environment variable
    if (!jwtSecret) {
        // It's good practice to throw an error if a critical environment variable is missing
        throw new Error('JWT_SECRET is not defined in environment variables.')
    }
    return jwt.sign({ id }, jwtSecret, {
        expiresIn: '1d' // Token valid for 1 day
    })
}

export default {
    // @desc    Register a new user
    // @route   POST /api/users/register
    // @access  Public
    register: async (req: Request, res: Response, next: NextFunction) => {
        try {
            const { username, email, password } = req.body as { username: string; email: string; password: string }

            // Validate input fields
            if (!username || !email || !password) {
                // Use httpError for client-side errors (400)
                return httpError(next, responseMessage.NOT_FOUND, req, 400)
            }

            // Check if user already exists by email or username
            const userExists = await User.findOne({ $or: [{ email }, { username }] })
            if (userExists) {
                return httpError(next, 'user already registered', req, 400)
            }

            // Create new user
            const user = await User.create({
                username,
                email,
                password
            })

            if (user) {
                // Use httpResponse for successful user creation
                httpResponse(
                    req,
                    res,
                    201, // 201 Created
                    responseMessage.SUCCESS, // Or a more specific message like 'User registered successfully'
                    {
                        _id: user._id,
                        username: user.username,
                        email: user.email,
                        token: generateToken(user._id as mongoose.Types.ObjectId) // Generate and send JWT token
                    }
                )
            } else {
                // If user creation somehow fails without prior error, indicate invalid data
                httpError(next, responseMessage.NOT_FOUND, req, 400)
            }
        } catch (err: unknown) {
            // Catch any unexpected errors during registration process
            if (err instanceof Error) {
                httpError(next, err, req, 500)
            } else {
                httpError(next, 'An unknown error occurred', req, 500)
            }
        }
    },

    // @desc    Authenticate a user & get token
    // @route   POST /api/users/login
    // @access  Public
    login: async (req: Request, res: Response, next: NextFunction) => {
        try {
            const { email, password } = req.body

            // Check for user email
            const user = await User.findOne({ email })

            // If user exists and password matches
            if (user && (await user.matchPassword(String(password)))) {
                // Use httpResponse for successful login
                httpResponse(
                    req,
                    res,
                    200, // 200 OK
                    responseMessage.SUCCESS, // Or a more specific message like 'Login successful'
                    {
                        _id: user._id,
                        username: user.username,
                        email: user.email,
                        token: generateToken(user._id as mongoose.Types.ObjectId) // Generate and send JWT token
                    }
                )
            } else {
                // Use httpError for authentication failures (401 Unauthorized)
                httpError(next, new Error('Invalid email or password'), req, 401)
            }
        } catch (err) {
            // Catch any unexpected errors during login process
            httpError(next, err, req, 500)
        }
    }
}
