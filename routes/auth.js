const express = require('express');
const bcrypt = require('bcryptjs');
const pool = require('../config/db');
const { generateToken, generateJWT, hashToken } = require('../utils/token');
const { sendVerificationEmail, sendPasswordResetEmail } = require('../utils/email');

const router = express.Router();

/**
 * User Registration Endpoint
 * POST /api/auth/register
 */
router.post('/register', async (req, res) => {
    try {
        const { firstName, lastName, email, password, confirmPassword } = req.body;

        // Validation
        if (!firstName || !lastName || !email || !password || !confirmPassword) {
            return res.status(400).json({
                success: false,
                message: 'Please provide all required fields'
            });
        }

        // Check if passwords match
        if (password !== confirmPassword) {
            return res.status(400).json({
                success: false,
                message: 'Passwords do not match'
            });
        }

        // Validate password length
        if (password.length < 6) {
            return res.status(400).json({
                success: false,
                message: 'Password must be at least 6 characters'
            });
        }

        // Validate email format
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return res.status(400).json({
                success: false,
                message: 'Please enter a valid email address'
            });
        }

        // Get connection from pool
        const connection = await pool.getConnection();

        try {
            // Check if user already exists
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length > 0) {
                return res.status(409).json({
                    success: false,
                    message: 'Email already registered'
                });
            }

            // Hash password
            const hashedPassword = await bcrypt.hash(password, 10);

            // Combine first and last name
            const fullName = `${firstName} ${lastName}`;

            // Generate verification token
            const verificationToken = generateToken();
            const tokenHash = hashToken(verificationToken);

            // Insert user into database
            const [result] = await connection.query(
                'INSERT INTO user (name, email, password, phone, email_verified, verification_token, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, NOW(), NOW())',
                [fullName, email, hashedPassword, null, false, tokenHash]
            );

            // Send verification email
            try {
                await sendVerificationEmail(email, verificationToken);
                console.log('Verification email sent to:', email);
            } catch (emailError) {
                console.error('Failed to send verification email:', emailError);
                // Continue even if email fails - user can request resend later
            }

            res.status(201).json({
                success: true,
                message: 'User registered successfully. Please check your email to verify your account.',
                userId: result.insertId,
                requiresVerification: true
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred during registration',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

/**
 * User Login Endpoint
 * POST /api/auth/login
 */
router.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // Validation
        if (!email || !password) {
            return res.status(400).json({
                success: false,
                message: 'Please provide email and password'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Find user by email
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length === 0) {
                return res.status(401).json({
                    success: false,
                    message: 'Invalid email or password'
                });
            }

            const user = rows[0];

            // Check if email is verified
            if (!user.email_verified) {
                return res.status(403).json({
                    success: false,
                    message: 'Please verify your email before logging in',
                    requiresVerification: true
                });
            }

            // Compare passwords
            const isPasswordValid = await bcrypt.compare(password, user.password);

            if (!isPasswordValid) {
                return res.status(401).json({
                    success: false,
                    message: 'Invalid email or password'
                });
            }

            // Generate JWT token
            const token = generateJWT(user.id, user.email);

            // Return user data (without password) with token
            const userResponse = {
                id: user.id,
                name: user.name,
                email: user.email,
                phone: user.phone,
                token: token
            };

            res.status(200).json({
                success: true,
                message: 'Login successful',
                user: userResponse
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred during login',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

/**
 * Email Verification Endpoint
 * POST /api/auth/verify-email
 */
router.post('/verify-email', async (req, res) => {
    try {
        const { token, email } = req.body;

        if (!token || !email) {
            return res.status(400).json({
                success: false,
                message: 'Token and email are required'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Find user by email
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            const user = rows[0];

            // Check if already verified
            if (user.email_verified) {
                return res.status(400).json({
                    success: false,
                    message: 'Email is already verified'
                });
            }

            // Verify token
            const tokenHash = hashToken(token);
            if (user.verification_token !== tokenHash) {
                return res.status(400).json({
                    success: false,
                    message: 'Invalid verification token'
                });
            }

            // Update user to mark email as verified
            await connection.query(
                'UPDATE user SET email_verified = ?, verification_token = NULL, updated_at = NOW() WHERE id = ?',
                [true, user.id]
            );

            res.status(200).json({
                success: true,
                message: 'Email verified successfully. You can now log in.'
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Email verification error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred during email verification',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

/**
 * Resend Verification Email Endpoint
 * POST /api/auth/resend-verification
 */
router.post('/resend-verification', async (req, res) => {
    try {
        const { email } = req.body;

        if (!email) {
            return res.status(400).json({
                success: false,
                message: 'Email is required'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Find user by email
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            const user = rows[0];

            // Check if already verified
            if (user.email_verified) {
                return res.status(400).json({
                    success: false,
                    message: 'Email is already verified'
                });
            }

            // Generate new verification token
            const verificationToken = generateToken();
            const tokenHash = hashToken(verificationToken);

            // Update verification token
            await connection.query(
                'UPDATE user SET verification_token = ?, updated_at = NOW() WHERE id = ?',
                [tokenHash, user.id]
            );

            // Send verification email
            try {
                await sendVerificationEmail(email, verificationToken);
            } catch (emailError) {
                console.error('Failed to send verification email:', emailError);
                return res.status(500).json({
                    success: false,
                    message: 'Failed to send verification email'
                });
            }

            res.status(200).json({
                success: true,
                message: 'Verification email sent. Please check your inbox.'
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Resend verification error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

/**
 * Email Verification via Link (GET endpoint for auto-verification)
 * GET /api/auth/verify-email/:token
 * Query params: ?email=user@example.com
 */
router.get('/verify-email/:token', async (req, res) => {
    try {
        const { token } = req.params;
        const { email } = req.query;

        if (!token || !email) {
            return res.status(400).json({
                success: false,
                message: 'Token and email are required'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Find user by email
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            const user = rows[0];

            // Check if already verified
            if (user.email_verified) {
                return res.status(200).json({
                    success: true,
                    message: 'Email is already verified',
                    alreadyVerified: true
                });
            }

            // Verify token
            const tokenHash = hashToken(token);
            if (user.verification_token !== tokenHash) {
                return res.status(400).json({
                    success: false,
                    message: 'Invalid or expired verification token'
                });
            }

            // Update user to mark email as verified
            await connection.query(
                'UPDATE user SET email_verified = ?, verification_token = NULL, updated_at = NOW() WHERE id = ?',
                [true, user.id]
            );

            res.status(200).json({
                success: true,
                message: 'Email verified successfully',
                userId: user.id,
                userName: user.name,
                userEmail: user.email
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Email verification error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred during email verification',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

/**
 * Test Email Endpoint (for debugging)
 * GET /api/auth/test-email
 */
router.get('/test-email', async (req, res) => {
    try {
        const testEmail = req.query.email || 'test@example.com';
        console.log('Testing email with credentials:');
        console.log('- Host:', process.env.EMAIL_HOST);
        console.log('- Port:', process.env.EMAIL_PORT);
        console.log('- User:', process.env.EMAIL_USER);
        console.log('- From:', process.env.EMAIL_FROM);
        console.log('- To:', testEmail);

        await sendVerificationEmail(testEmail, 'test-token-12345');

        res.status(200).json({
            success: true,
            message: 'Test email sent successfully! Check your inbox.'
        });
    } catch (error) {
        console.error('Test email error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to send test email',
            error: error.message
        });
    }
});

/**
 * Forgot Password Endpoint - Request password reset
 * POST /api/auth/forgot-password
 */
router.post('/forgot-password', async (req, res) => {
    try {
        const { email } = req.body;

        if (!email) {
            return res.status(400).json({
                success: false,
                message: 'Email is required'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Find user by email
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length === 0) {
                // Don't reveal if email exists or not for security
                return res.status(200).json({
                    success: true,
                    message: 'If an account exists with this email, a password reset link has been sent.'
                });
            }

            const user = rows[0];

            // Generate password reset token
            const resetToken = generateToken();
            const tokenHash = hashToken(resetToken);

            // Store reset token with expiration (1 hour from now)
            await connection.query(
                'UPDATE user SET reset_token = ?, reset_token_expires = DATE_ADD(NOW(), INTERVAL 1 HOUR), updated_at = NOW() WHERE id = ?',
                [tokenHash, user.id]
            );

            // Send password reset email
            try {
                await sendPasswordResetEmail(email, resetToken);
                console.log('Password reset email sent to:', email);
            } catch (emailError) {
                console.error('Failed to send password reset email:', emailError);
                return res.status(500).json({
                    success: false,
                    message: 'Failed to send password reset email'
                });
            }

            res.status(200).json({
                success: true,
                message: 'If an account exists with this email, a password reset link has been sent.'
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Forgot password error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

/**
 * Reset Password Endpoint - Confirm password reset with token
 * POST /api/auth/reset-password
 */
router.post('/reset-password', async (req, res) => {
    try {
        const { token, email, password, confirmPassword } = req.body;

        // Validate input
        if (!token || !email || !password || !confirmPassword) {
            return res.status(400).json({
                success: false,
                message: 'Token, email, and password are required'
            });
        }

        if (password !== confirmPassword) {
            return res.status(400).json({
                success: false,
                message: 'Passwords do not match'
            });
        }

        if (password.length < 6) {
            return res.status(400).json({
                success: false,
                message: 'Password must be at least 6 characters'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Find user by email
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            const user = rows[0];

            // Check if token exists and is valid
            if (!user.reset_token) {
                return res.status(400).json({
                    success: false,
                    message: 'No password reset request found. Please request a new password reset.'
                });
            }

            // Check if token has expired
            if (new Date() > new Date(user.reset_token_expires)) {
                return res.status(400).json({
                    success: false,
                    message: 'Password reset link has expired. Please request a new one.'
                });
            }

            // Verify token
            const tokenHash = hashToken(token);
            if (user.reset_token !== tokenHash) {
                return res.status(400).json({
                    success: false,
                    message: 'Invalid password reset token'
                });
            }

            // Hash new password
            const hashedPassword = await bcrypt.hash(password, 10);

            // Update password and clear reset token
            await connection.query(
                'UPDATE user SET password = ?, reset_token = NULL, reset_token_expires = NULL, updated_at = NOW() WHERE id = ?',
                [hashedPassword, user.id]
            );

            res.status(200).json({
                success: true,
                message: 'Password reset successfully. You can now log in with your new password.'
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Reset password error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred during password reset',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

/**
 * Verify Reset Token Endpoint (Optional)
 * GET /api/auth/verify-reset-token/:token
 * Query params: ?email=user@example.com
 */
router.get('/verify-reset-token/:token', async (req, res) => {
    try {
        const { token } = req.params;
        const { email } = req.query;

        if (!token || !email) {
            return res.status(400).json({
                success: false,
                message: 'Token and email are required'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Find user by email
            const [rows] = await connection.query(
                'SELECT * FROM user WHERE email = ?',
                [email]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            const user = rows[0];

            // Check if token exists and is valid
            if (!user.reset_token) {
                return res.status(400).json({
                    success: false,
                    message: 'No password reset request found'
                });
            }

            // Check if token has expired
            if (new Date() > new Date(user.reset_token_expires)) {
                return res.status(400).json({
                    success: false,
                    message: 'Password reset link has expired'
                });
            }

            // Verify token
            const tokenHash = hashToken(token);
            if (user.reset_token !== tokenHash) {
                return res.status(400).json({
                    success: false,
                    message: 'Invalid password reset token'
                });
            }

            res.status(200).json({
                success: true,
                message: 'Token is valid',
                userEmail: user.email,
                userName: user.name
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Verify reset token error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred',
            error: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

module.exports = router;
