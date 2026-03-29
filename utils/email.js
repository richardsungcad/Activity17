const nodemailer = require('nodemailer');
require('dotenv').config();

// Create email transporter
const transporter = nodemailer.createTransport({
    host: process.env.EMAIL_HOST,
    port: process.env.EMAIL_PORT,
    secure: false, // true for 465, false for other ports
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    },
    tls: {
        rejectUnauthorized: false
    }
});

/**
 * Send verification email
 * @param {string} userEmail - User's email address
 * @param {string} verificationToken - Token for email verification
 * @returns {Promise}
 */
async function sendVerificationEmail(userEmail, verificationToken) {
    try {
        // Create verification URL - use FRONTEND_URL from environment or default
        const frontendUrl = process.env.FRONTEND_URL || 'http://localhost/Tools%20Prod';
        const verificationLink = `${frontendUrl}/verify-email.html?token=${verificationToken}&email=${encodeURIComponent(userEmail)}`;

        const mailOptions = {
            from: process.env.EMAIL_FROM,
            to: userEmail,
            subject: 'Email Verification - Richard Tools Hub',
            html: `
                <!DOCTYPE html>
                <html>
                <head>
                    <meta charset="UTF-8">
                    <style>
                        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
                        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
                        .header { background-color: #667eea; color: white; padding: 20px; text-align: center; border-radius: 5px 5px 0 0; }
                        .content { background-color: #f9f9f9; padding: 30px; border: 1px solid #ddd; border-radius: 0 0 5px 5px; }
                        .button { display: inline-block; background-color: #007bff; color: white; padding: 15px 40px; text-decoration: none; border-radius: 5px; font-weight: bold; margin: 20px 0; }
                        .footer { margin-top: 20px; font-size: 12px; color: #666; text-align: center; }
                        .link-text { margin: 15px 0; word-break: break-all; }
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="header">
                            <h1>Welcome to Richard Tools Hub!</h1>
                        </div>
                        <div class="content">
                            <p>Thank you for registering. Please verify your email address to complete your signup.</p>
                            
                            <p><strong>Click the button below to verify your email:</strong></p>
                            
                            <center>
                                <a href="${verificationLink}" class="button">Verify Email Address</a>
                            </center>
                            
                            <p style="text-align: center; margin-top: 30px;">
                                <strong>Or copy and paste this link in your browser:</strong><br>
                                <span class="link-text">${verificationLink}</span>
                            </p>
                            
                            <div class="footer">
                                <p>This verification link will expire in 24 hours.</p>
                                <p>If you did not create this account, please ignore this email.</p>
                            </div>
                        </div>
                    </div>
                </body>
                </html>
            `
        };

        const info = await transporter.sendMail(mailOptions);
        console.log('Verification email sent:', info.response);
        return true;
    } catch (error) {
        console.error('Error sending verification email:', error);
        throw error;
    }
}

/**
 * Send password reset email
 * @param {string} userEmail - User's email address
 * @param {string} resetToken - Token for password reset
 * @returns {Promise}
 */
async function sendPasswordResetEmail(userEmail, resetToken) {
    try {
        const frontendUrl = process.env.FRONTEND_URL || 'http://localhost/Tools%20Prod';
        const resetLink = `${frontendUrl}/reset-password.html?token=${resetToken}&email=${encodeURIComponent(userEmail)}`;

        const mailOptions = {
            from: process.env.EMAIL_FROM,
            to: userEmail,
            subject: 'Password Reset - Richard Tools Hub',
            html: `
                <!DOCTYPE html>
                <html>
                <head>
                    <meta charset="UTF-8">
                    <style>
                        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
                        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
                        .header { background-color: #dc3545; color: white; padding: 20px; text-align: center; border-radius: 5px 5px 0 0; }
                        .content { background-color: #f9f9f9; padding: 30px; border: 1px solid #ddd; border-radius: 0 0 5px 5px; }
                        .button { display: inline-block; background-color: #dc3545; color: white; padding: 15px 40px; text-decoration: none; border-radius: 5px; font-weight: bold; margin: 20px 0; }
                        .footer { margin-top: 20px; font-size: 12px; color: #666; text-align: center; }
                        .link-text { margin: 15px 0; word-break: break-all; }
                        .warning { color: #dc3545; font-weight: bold; }
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="header">
                            <h1>Password Reset Request</h1>
                        </div>
                        <div class="content">
                            <p>We received a request to reset your password for your Richard Tools Hub account.</p>
                            
                            <p><strong>Click the button below to reset your password:</strong></p>
                            
                            <center>
                                <a href="${resetLink}" class="button">Reset Password</a>
                            </center>
                            
                            <p style="text-align: center; margin-top: 30px;">
                                <strong>Or copy and paste this link in your browser:</strong><br>
                                <span class="link-text">${resetLink}</span>
                            </p>
                            
                            <div class="footer">
                                <p><span class="warning">⚠ This reset link will expire in 1 hour.</span></p>
                                <p>If you did not request a password reset, please ignore this email or contact support.</p>
                            </div>
                        </div>
                    </div>
                </body>
                </html>
            `
        };

        const info = await transporter.sendMail(mailOptions);
        console.log('Password reset email sent:', info.response);
        return true;
    } catch (error) {
        console.error('Error sending password reset email:', error);
        throw error;
    }
}

module.exports = {
    transporter,
    sendVerificationEmail,
    sendPasswordResetEmail
};
