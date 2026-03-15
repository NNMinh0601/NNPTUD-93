let jwt = require('jsonwebtoken')
let userModel = require('../schemas/users')
module.exports = {
    checkLogin: function (req, res, next) {
        try {
            let authorizationToken = req.headers.authorization;
            if (!authorizationToken) {
                res.status(403).send({
                    message: "ban chua dang nhap"
                })
                return;
            }

            if (!authorizationToken.startsWith("Bearer ")) {
                res.status(403).send({
                    message: "ban chua dang nhap"
                })
                return;
            }

            let token = authorizationToken.split(' ')[1];

            // jwt.verify sẽ tự kiểm tra hạn token (exp) nếu có
            let decoded = jwt.verify(token, 'HUTECH');

            // Lưu thông tin user vào request để dùng cho các middleware/handler sau
            req.userId = decoded.id;
            req.tokenPayload = decoded;

            next();
        } catch (error) {
            res.status(403).send({
                message: "ban chua dang nhap"
            })
            return;
        }
    },
    checkRole: function (roles) {
        return async function (req, res, next) {
            try {
                let allowRoles = Array.isArray(roles) ? roles : [roles];
                let user = await userModel.findOne({
                    _id: req.userId,
                    isDeleted: false
                }).populate({ path: 'role', select: 'name' });

                if (!user || !user.role) {
                    res.status(403).send({
                        message: "ban khong co quyen truy cap"
                    })
                    return;
                }

                let userRoleName = (user.role.name || '').toLowerCase();
                let userRoleId = user.role._id.toString();
                let hasPermission = allowRoles.some(function (role) {
                    if (!role) return false;
                    let roleValue = role.toString().toLowerCase();
                    return roleValue === userRoleName || roleValue === userRoleId;
                });

                if (!hasPermission) {
                    res.status(403).send({
                        message: "ban khong co quyen truy cap"
                    })
                    return;
                }
                req.user = user;
                next();
            } catch (error) {
                res.status(403).send({
                    message: "ban khong co quyen truy cap"
                })
            }
        }
    }
}