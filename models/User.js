import moongoose from "mongoose";
import bcrypt from "bcryptjs";

const userSchema = new moongoose.Schema({
    email: {
        type: String,
        required: true,},
        password: {
            type: String,
            required: true,
        }
    });


userSchema.pre("save", async function (next) {
    if (!this.isModified("password")) {
        return next();
    }
    this.password = await bcrypt.hash(this.password, 10);
    next();
});

export default moongoose.model("User", userSchema);