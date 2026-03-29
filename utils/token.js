const crypto = require('crypto');
const jwt = require('jsonwebtoken');
require('dotenv').config();

/**
 * Generate a random token for email verification or password reset
 * @returns {string} Random token
 */
function generateToken() {
    return crypto.randomBytes(32).toString('hex');
}

/**
 * Generate JWT token for authentication
 * @param {number} userId - User ID
 * @param {string} email - User email
 * @returns {string} JWT token
 */
function generateJWT(userId, email) {
    return jwt.sign(
        { userId, email },
        process.env.JWT_SECRET,
        { expiresIn: process.env.JWT_EXPIRE }
    );
}

/**
 * Verify JWT token
 * @param {string} token - JWT token to verify
 * @returns {object} Decoded token data
 */
function verifyJWT(token) {
    try {
        return jwt.verify(token, process.env.JWT_SECRET);
    } catch (error) {
        console.error('JWT verification error:', error.message);
        return null;
    }
}

/**
 * Generate token hash for storage
 * @param {string} token - Token to hash
 * @returns {string} Token hash
 */
function hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

module.exports = {
    generateToken,
    generateJWT,
    verifyJWT,
    hashToken
};
