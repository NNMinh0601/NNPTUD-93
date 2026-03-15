var express = require("express");
var router = express.Router();
let bcrypt = require('bcrypt')
let { userPostValidation, validateResult } =
  require('../utils/validationHandler')
let { checkLogin, checkRole } = require('../utils/authHandler')

let userController = require("../controllers/users");
let userModel = require("../schemas/users");


// admin, mod: được xem danh sách user (ReadAll)
router.get("/", checkLogin, checkRole(['admin', 'mod']), async function (req, res, next) {
  let result = await userController.getAllUser();
  res.send(result)
});

router.get("/:id",checkLogin, async function (req, res, next) {
  try {
    let result = await userController.FindByID(req.params.id)
    if (result) {
      res.send(result);
    }
    else {
      res.status(404).send({ message: "id not found" });
    }
  } catch (error) {
    res.status(404).send({ message: "id not found" });
  }
});

router.post("/", checkLogin, checkRole('admin'), userPostValidation, validateResult,
  async function (req, res, next) {
    try {
      let newItem = await userController.CreateAnUser(
        req.body.username,
        req.body.password,
        req.body.email,
        req.body.role,
        "", "",
        false
      )
      // populate cho đẹp
      let saved = await userController.FindByID(newItem._id);
      res.send(saved);
    } catch (err) {
      res.status(400).send({ message: err.message });
    }
  });

// Đổi mật khẩu cho user đang đăng nhập với oldPassword và newPassword
router.post("/change-password", checkLogin, async function (req, res, next) {
  try {
    let { oldPassword, newPassword } = req.body;

    if (!oldPassword || !newPassword) {
      return res.status(400).send({ message: "oldPassword và newPassword là bắt buộc" });
    }

    // Lấy user hiện tại theo id từ token
    let user = await userModel.findOne({ _id: req.userId, isDeleted: false });
    if (!user) {
      return res.status(404).send({ message: "user not found" });
    }

    // Kiểm tra oldPassword đúng hay không
    let isMatch = bcrypt.compareSync(oldPassword, user.password);
    if (!isMatch) {
      return res.status(400).send({ message: "oldPassword khong chinh xac" });
    }

    // Gán mật khẩu mới, pre-save hook sẽ tự hash
    user.password = newPassword;
    await user.save();

    res.send({ message: "doi mat khau thanh cong" });
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});

router.put("/:id", checkLogin, checkRole('admin'), async function (req, res, next) {
  try {
    let id = req.params.id;
    let updatedItem = await userModel.findOne({ _id: id, isDeleted: false })
    if (!updatedItem) return res.status(404).send({ message: "id not found" });
    let keys = Object.keys(req.body);
    for (const key of keys) {
      updatedItem[key] = req.body[key];
    }
    await updatedItem.save();
    let populated = await userModel
      .findById(updatedItem._id)
    res.send(populated);
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});
router.delete("/:id", checkLogin, checkRole('admin'), async function (req, res, next) {
  try {
    let id = req.params.id;
    let updatedItem = await userModel.findByIdAndUpdate(
      id,
      { isDeleted: true },
      { new: true }
    );
    if (!updatedItem) {
      return res.status(404).send({ message: "id not found" });
    }
    res.send(updatedItem);
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});

module.exports = router;