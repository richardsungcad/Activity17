const express = require('express');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const pool = require('../config/db');
const { authenticateToken } = require('../middleware/auth');

const router = express.Router();

// Configure multer for file uploads
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const uploadDir = path.join(__dirname, '../uploads');
        if (!fs.existsSync(uploadDir)) {
            fs.mkdirSync(uploadDir, { recursive: true });
        }
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        const uniqueName = `profile_${req.params.id}_${Date.now()}${path.extname(file.originalname)}`;
        cb(null, uniqueName);
    }
});

const upload = multer({
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 }, // 5MB limit
    fileFilter: (req, file, cb) => {
        const allowedTypes = /jpeg|jpg|png|gif/;
        const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
        const mimetype = allowedTypes.test(file.mimetype);

        if (mimetype && extname) {
            return cb(null, true);
        } else {
            cb(new Error('Only image files (JPEG, PNG, GIF) are allowed'));
        }
    }
});

/**
 * Get User Profile
 * GET /api/users/profile/:id
 */
router.get('/profile/:id', authenticateToken, async (req, res) => {
    try {
        const userId = req.params.id;

        const connection = await pool.getConnection();

        try {
            const [rows] = await connection.query(
                'SELECT id, name, email, phone, profile_pic FROM user WHERE id = ?',
                [userId]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            res.status(200).json({
                success: true,
                user: rows[0]
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Get profile error:', error);
        res.status(500).json({
            success: false,
            message: 'Error fetching profile'
        });
    }
});

/**
 * Update User Profile
 * PUT /api/users/update-profile/:id
 */
router.put('/update-profile/:id', authenticateToken, async (req, res) => {
    try {
        const userId = req.params.id;
        const { name, phone } = req.body;

        if (!name) {
            return res.status(400).json({
                success: false,
                message: 'Name is required'
            });
        }

        const connection = await pool.getConnection();

        try {
            const [result] = await connection.query(
                'UPDATE user SET name = ?, phone = ?, updated_at = NOW() WHERE id = ?',
                [name, phone || null, userId]
            );

            if (result.affectedRows === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            res.status(200).json({
                success: true,
                message: 'Profile updated successfully'
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Update profile error:', error);
        res.status(500).json({
            success: false,
            message: 'Error updating profile'
        });
    }
});

/**
 * Upload Profile Picture
 * POST /api/users/upload-profile-picture/:id
 */
router.post('/upload-profile-picture/:id', authenticateToken, (req, res, next) => {
    upload.single('profilePicture')(req, res, async function(err) {
        try {
            if (err instanceof multer.MulterError) {
                return res.status(400).json({
                    success: false,
                    message: `Upload error: ${err.message}`
                });
            } else if (err) {
                return res.status(400).json({
                    success: false,
                    message: err
                });
            }

            const userId = req.params.id;

            if (!req.file) {
                return res.status(400).json({
                    success: false,
                    message: 'No file uploaded'
                });
            }

            const filename = req.file.filename;

            const connection = await pool.getConnection();

            try {
                // Get old profile picture to delete
                const [rows] = await connection.query(
                    'SELECT profile_pic FROM user WHERE id = ?',
                    [userId]
                );

                if (rows.length === 0) {
                    // Delete uploaded file if user not found
                    const filePath = req.file.path;
                    if (fs.existsSync(filePath)) {
                        fs.unlinkSync(filePath);
                    }
                    return res.status(404).json({
                        success: false,
                        message: 'User not found'
                    });
                }

                if (rows[0].profile_pic) {
                    const oldPath = path.join(__dirname, '../uploads', rows[0].profile_pic);
                    if (fs.existsSync(oldPath)) {
                        fs.unlinkSync(oldPath);
                    }
                }

                // Update profile picture in database
                const [result] = await connection.query(
                    'UPDATE user SET profile_pic = ?, updated_at = NOW() WHERE id = ?',
                    [filename, userId]
                );

                if (result.affectedRows === 0) {
                    return res.status(404).json({
                        success: false,
                        message: 'User not found'
                    });
                }

                res.status(200).json({
                    success: true,
                    message: 'Profile picture uploaded successfully',
                    filename: filename
                });

            } finally {
                connection.release();
            }

        } catch (error) {
            console.error('Upload profile picture error:', error);
            res.status(500).json({
                success: false,
                message: 'Error uploading profile picture',
                error: error.message
            });
        }
    });
});

/**
 * Change Password
 * PUT /api/users/change-password/:id
 */
router.put('/change-password/:id', authenticateToken, async (req, res) => {
    try {
        const userId = req.params.id;
        const { currentPassword, newPassword } = req.body;

        if (!currentPassword || !newPassword) {
            return res.status(400).json({
                success: false,
                message: 'Current and new password are required'
            });
        }

        if (newPassword.length < 6) {
            return res.status(400).json({
                success: false,
                message: 'New password must be at least 6 characters'
            });
        }

        const connection = await pool.getConnection();

        try {
            // Get user
            const [rows] = await connection.query(
                'SELECT password FROM user WHERE id = ?',
                [userId]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            // Verify current password
            const isPasswordValid = await bcrypt.compare(currentPassword, rows[0].password);

            if (!isPasswordValid) {
                return res.status(401).json({
                    success: false,
                    message: 'Current password is incorrect'
                });
            }

            // Hash new password
            const hashedPassword = await bcrypt.hash(newPassword, 10);

            // Update password
            const [result] = await connection.query(
                'UPDATE user SET password = ?, updated_at = NOW() WHERE id = ?',
                [hashedPassword, userId]
            );

            res.status(200).json({
                success: true,
                message: 'Password changed successfully'
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Change password error:', error);
        res.status(500).json({
            success: false,
            message: 'Error changing password'
        });
    }
});

/**
 * Delete Account
 * DELETE /api/users/delete-account/:id
 */
router.delete('/delete-account/:id', authenticateToken, async (req, res) => {
    try {
        const userId = req.params.id;

        const connection = await pool.getConnection();

        try {
            // Get user's profile picture
            const [rows] = await connection.query(
                'SELECT profile_pic FROM user WHERE id = ?',
                [userId]
            );

            if (rows.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: 'User not found'
                });
            }

            // Delete profile picture if exists
            if (rows[0].profile_pic) {
                const picPath = path.join(__dirname, '../uploads', rows[0].profile_pic);
                if (fs.existsSync(picPath)) {
                    fs.unlinkSync(picPath);
                }
            }

            // Delete user
            const [result] = await connection.query(
                'DELETE FROM user WHERE id = ?',
                [userId]
            );

            res.status(200).json({
                success: true,
                message: 'Account deleted successfully'
            });

        } finally {
            connection.release();
        }

    } catch (error) {
        console.error('Delete account error:', error);
        res.status(500).json({
            success: false,
            message: 'Error deleting account'
        });
    }
});

module.exports = router;
