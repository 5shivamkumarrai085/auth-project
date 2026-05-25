require('dotenv').config();

const express = require('express');
const path = require('path');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const app = express();

const userModel = require('./models/user');

app.set("view engine", "ejs");

app.use(express.json());

app.use(express.urlencoded({ extended: true }));

app.use(cookieParser());

app.use(express.static(path.join(__dirname, "public")));


// HOME PAGE

app.get('/', function(req, res){

    res.render("index");

});


// LOGIN PAGE

app.get('/login', function(req, res){

    res.render("login");

});


// SIGNUP

app.post('/create', async function(req, res){

    let { username, email, password, age } = req.body;

    let user = await userModel.findOne({ email });

    if(user){

        return res.send("User already exists");

    }

    bcrypt.genSalt(10, function(err, salt){

        bcrypt.hash(password, salt, async function(err, hash){

            let createdUser = await userModel.create({

                username,
                email,
                password: hash,
                age

            });

            let token = jwt.sign(

                {
                    email: email,
                    userid: createdUser._id
                },

                process.env.JWT_SECRET

            );

            res.cookie("token", token, {

                httpOnly: true

            });

            res.redirect("/profile");

        });

    });

});


// LOGIN

app.post('/login', async function(req,res){

    let { email, password } = req.body;

    let user = await userModel.findOne({ email });

    if(!user){

        return res.send("User not found");

    }

    bcrypt.compare(password, user.password, function(err, result){

        if(result){

            let token = jwt.sign(

                {
                    email: email,
                    userid: user._id
                },

                process.env.JWT_SECRET

            );

            res.cookie("token", token, {

                httpOnly: true

            });

            res.redirect("/profile");

        }

        else{

            res.send("Wrong password");

        }

    });

});


// AUTH MIDDLEWARE

function isLoggedIn(req,res,next){

    let token = req.cookies.token;

    if(!token){

        return res.send("You must login first");

    }

    let data = jwt.verify(

        token,

        process.env.JWT_SECRET

    );

    req.user = data;

    next();

}


// PROFILE

app.get('/profile', isLoggedIn, async function(req,res){

    let user = await userModel.findOne({

        email: req.user.email

    });

    res.render("profile", { user });

});


// LOGOUT

app.get('/logout', function(req,res){

    res.cookie("token","");

    res.redirect("/login");

});


app.listen(3000,function(){

    console.log("Server running");

});