require("dotenv").config()
const cookieParser = require("cookie-parser")
const marked = require("marked")
const jwt = require("jsonwebtoken")
const sanitizeHTML = require("sanitize-html")
const bcrypt = require("bcrypt")
const express = require("express")
const db = require("better-sqlite3")("myApp.db")
db.pragma("journal_mode = WAL")

//database setup start

const createTables = db.transaction(()=>{
    db.prepare(`
        CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username NOT NULL UNIQUE,
        password NOT NULL 
        )
        `).run()
    db.prepare(
        `
        CREATE TABLE IF NOT EXISTS posts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        createdDate TEXT,
        title STRING NOT NULL,
        content STRING NOT NULL,
        authorid INTEGER,
        FOREIGN KEY (authorid) REFERENCES users (id)
        )
        `
    ).run()
})

createTables()

//database setup end


const app = express()

app.set("view engine","ejs")
app.use(express.static("public"))
app.use(cookieParser())


app.use((req,res,next)=>{
    res.locals.filterUserHTML = function(content){
        return sanitizeHTML(marked.parse(content),{
            allowedTags:["br","p","b","ul","ol","li","i","em","strong","code","h1","h2","h3","h4","h5","h6"],
            allowedAttributes:{}
        })
    }
    res.locals.errors = []
    
    try{
        const decodedToken = jwt.verify(req.cookies.UserToken,process.env.SECRETKEY)
        req.user = decodedToken
        const matchUser = db.prepare("SELECT * FROM users WHERE USERNAME = ?")
        const matchUserResult = matchUser.get(req.user.username)
        if(!matchUserResult){
            req.user = false
        }
    }catch(err){
        req.user = false
    }
    res.locals.user = req.user
    console.log(req.user)
    next()
})

function mustBeLoggedIn(req,res,next){
    if(req.user){
        return next()
    }
    const errors = ["You must be logged in to access that"]
    res.render("Landing",{errors})
}

app.use(express.urlencoded({extended:false}))
app.get('/',(req,res)=>{
    if(req.user){
        const getPosts = db.prepare("SELECT * FROM posts WHERE authorid = ? ORDER BY createdDate DESC")
        const posts = getPosts.all(req.user.id)
        return res.render("Home",{posts,name:req.user.username})
    }
    res.render("Landing")
})
app.get('/login',(req,res)=>{
    res.render("Login")
})
app.get('/logout',(req,res)=>{
    res.clearCookie('UserToken')
    res.redirect('/')
})
app.post('/login',(req,res)=>{
    let errors = []

    if(typeof req.body.username != "string"){req.body.username = ""}
    if(typeof req.body.password != "string"){req.body.password = ""}

    req.body.username = req.body.username.trim()

    if(!req.body.username || !req.body.password){
        errors=["Invalid user credentials"]
        return res.render('Login',{errors})
    }
    
        
    
    const matchUser = db.prepare("SELECT * FROM users WHERE USERNAME = ?")
    const matchUserResult = matchUser.get(req.body.username)

    if(!matchUserResult){
        errors=["Invalid user credentials"]
        return res.render('Login',{errors})
    }

    const passwordMatch = bcrypt.compareSync(req.body.password,matchUserResult.password)

    if(!passwordMatch){
        errors=["Invalid user credentials"]
        return res.render('Login',{errors})
    }
    
    //log the user in by giving them a cookie

    const tokenValue = jwt.sign({exp:Math.floor(Date.now() / 1000) + 60 * 60 * 24,username: matchUserResult.username,id:matchUserResult.id},process.env.SECRETKEY)
    res.cookie("UserToken",tokenValue,{
        httpOnly:true,
        secure:false,
        sameSite:"strict",
        maxAge:1000*60*60*24
    })
    res.redirect("/")
})



app.post('/register',(req,res)=>{
    const errors = []

    if(typeof req.body.username != "string"){req.body.username = ""}
    if(typeof req.body.password != "string"){req.body.password = ""}

    req.body.username = req.body.username.trim()

    if(!req.body.username){errors.push("You must enter a username")}
    if(req.body.username && req.body.username.length < 3){errors.push("Username must have al least 3 characters")}
    if(req.body.username && req.body.username.length > 10){errors.push("Username cannot exceed 10 characters")}
    if(req.body.username && !req.body.username.match(/^[a-zA-Z0-9]+$/)){errors.push("Username can only contain letters and numbers")}
    const matchUser = db.prepare("SELECT * FROM users WHERE USERNAME = ?")
    const matchUserResult = matchUser.get(req.body.username)
    if(matchUserResult){errors.push("This Username is taken")}

    if(!req.body.password){errors.push("You must enter a password")}
    if(req.body.password && req.body.password.length < 6){errors.push("password must have al least 6 characters")}
    if(req.body.password && req.body.password.length > 32){errors.push("password cannot exceed 32 characters")}

    if(errors.length){
        return res.render("Landing",{errors})
    }
    

    //save the user credentials in a database
    const salt = bcrypt.genSaltSync(10)

    req.body.password = bcrypt.hashSync(req.body.password,salt)
    const saveCredentials = db.prepare("INSERT INTO users (username,password) VALUES (?,?)")
    const credentials = saveCredentials.run(req.body.username,req.body.password)
    const getId = db.prepare("SELECT * FROM users WHERE ROWID = ?")
    const theUser = getId.get(credentials.lastInsertRowid)
    //log the user in by giving them a cookie

    const tokenValue = jwt.sign({exp:Math.floor(Date.now() / 1000) + 60 * 60 * 24,username: theUser.username,id:theUser.id},process.env.SECRETKEY)
    res.cookie("UserToken",tokenValue,{
        httpOnly:true,
        secure:true,
        sameSite:"strict",
        maxAge:1000*60*60*24
    })
    res.render('Greet')
})

app.get('/create-post',mustBeLoggedIn,(req,res)=>{
    res.render('CreatePost')
})

function sharedPostValidation(req){
    const errors = []
    if(typeof req.body.title != 'string'){req.body.title = ''}
    if(typeof req.body.content != 'string'){req.body.title = ''}

//trim/sanitize html

    req.body.title = sanitizeHTML(req.body.title.trim(),{allowedTags:[],allowedAttributes:{}})
    req.body.content = sanitizeHTML(req.body.content.trim(),{allowedTags:[],allowedAttributes:{}})

    if(!req.body.title){errors.push("You must provide a Title")}
    if(!req.body.content){errors.push("Content cannot be empty")}

    return errors
}
app.post('/create-post',mustBeLoggedIn,(req,res)=>{
    const errors = sharedPostValidation(req)

    if(errors.length){
        return res.render('CreatePost',{errors})
    }
    //save into database
    const savePost = db.prepare('INSERT INTO posts (title,content,authorid,createdDate) VALUES (?, ?, ?, ?)')
    const result = savePost.run(req.body.title , req.body.content , req.user.id , new Date().toISOString())

    const getPost = db.prepare('SELECT * FROM posts WHERE ROWID = ?')
    const thePost = getPost.get(result.lastInsertRowid)

    res.redirect(`/post/${thePost.id}`)
})
app.get('/post/:id',mustBeLoggedIn,(req,res)=>{
    const getPost = db.prepare('SELECT posts.*,users.username FROM posts INNER JOIN users ON posts.authorid = users.id WHERE posts.id = ?')
    const post = getPost.get(req.params.id)
    
    if(!post){
        return res.redirect("/")
    }
    let isSame;
    if(post.authorid == req.user.id){
        isSame = true;
    }else{
        isSame = false;
    }
    res.render("CheckPost",{post:post,sameUser:isSame})
})
app.get('/edit-post/:id',mustBeLoggedIn,(req,res)=>{
    const getPost = db.prepare('SELECT * FROM posts WHERE id = ?')
    const post = getPost.get(req.params.id)

    res.render('EditPost',{post})
})
app.post('/edit-post/:id',mustBeLoggedIn,(req,res)=>{
    const getPost = db.prepare('SELECT posts.*,users.username FROM posts INNER JOIN users ON posts.authorid = users.id WHERE posts.id = ?')
    const post = getPost.get(req.params.id)
    if(!post){
        return res.redirect("/")
    }
    if(post.authorid != req.user.id){
        return res.redirect("/")
    }
const errors = sharedPostValidation(req)
if(errors.length){
    return res.render('EditPost',{errors})
}
    const upDateDatabase = db.prepare("UPDATE posts SET title = ?, content = ? WHERE ROWID = ?")
    upDateDatabase.run(req.body.title,req.body.content,req.params.id)
    res.redirect(`/post/${req.params.id}`)
})


app.post('/delete-post/:id',mustBeLoggedIn,(req,res)=>{
    const getPost = db.prepare('SELECT posts.*,users.username FROM posts INNER JOIN users ON posts.authorid = users.id WHERE posts.id = ?')
    const post = getPost.get(req.params.id)
    if(!post){
        return res.redirect("/")
    }
    if(post.authorid != req.user.id){
        return res.redirect("/")
    }

    const upDateDatabase = db.prepare("DELETE FROM posts WHERE id=?")
    upDateDatabase.run(req.params.id)
    res.redirect('/')
})
app.listen(3000)