const express = require("express")
const db = require("./db")
const bcr = require("bcryptjs")
const jwt = require("jsonwebtoken")
const SECRET = "jhygfljgfuiegfKJIUGFLIUREhgmnbdk_fdklfjelijrl546632"
const app = express()
const cors = require("cors")
app.use(cors())
app.use(express.json())
const PORT = 3000


const auth = (req,res,next) => {
    const authHeader = req.headers.authorization
    if (!authHeader) {
        return res.status(401).json({error:"Failed take token"})
    }
    const token = authHeader.split(" ")[1]
    if (!token) {
        return res.status(401).json({error:"Ivalid token format"})
    }
    try {
        const decoded = jwt.verify(token, SECRET)
        req.user = decoded
        next()
    } catch (error) {
        return res.status(403).json({error: "invalid token"})
    }
}

app.get("/", (req,res) =>{
    return res.status(200).json({text:"joe"})
})

app.post("/auth/signin", (req,res)=>{
    try {
        const{username,password} = req.body

        if (!username||!password) {
            return res.status(400).json({error:"."})
        }

        const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username)

        const exists = db.prepare(
            "SELECT id FROM users WHERE username = ?"
        ).get(username)
        if(!exists) return res.status(400).json({error: "Netu polzovatela"})       

        const valid = bcr.compareSync(password, user.password)
        if (!valid) {
            return res.status(401).json({error:"Nepravilniy password"})
        }

        const {password: _, ...safeUser} = user
        
        const token = jwt.sign({...safeUser}, SECRET, {expiresIn: "24h"})
        res.status(200).json({success: true, token, user: safeUser})

    } catch (error) {
        console.error(error)
        return res.status(500).json({error:"Oshipka"})
    }
})

app.post("/auth/signup", (req,res)=>{
    try {
        const{username,password,email} = req.body

        if (!username||!password) {
            return res.status(400).json({error:"."})
        }

        if(username.lenght<3){
            return res.status(400).json({error:"."})
        }

        if(password.lenght<6){
            return res.status(400).json({error:"."})
        }

        const exists = db.prepare(
            "SELECT id FROM users WHERE username = ?"
        ).get(username)

        if(exists) return res.status(400).json({error: "llll"})
        
        const salt = bcr.genSaltSync(10)
        const hash = bcr.hashSync(password,salt)
        const role = "user"
        const info = db.prepare(`
            INSERT INTO users (username, password, email, role)
            VALUES(?,?,?,?)
            `).run(username.trim(),hash,email.trim(),role)

        const newUser = db.prepare(`SELECT * FROM users WHERE id = ?`).get(info.lastInsertRowid)

        const {password: _, ...safeUser} = newUser

        const token = jwt.sign({...safeUser}, SECRET, {expiresIn: "24h"})
        res.status(201).json({success: true, token, user: safeUser})
    } catch (err) {
        console.error(err)
        return res.status(500).json({error:"Failed to fetch"})
    }
})

app.delete("/api/items/:id", auth, (req, res) =>{
    try {
        const {id} = req.params
        
        const victim = db.prepare("SELECT * FROM items WHERE id = ?").get(id)

        if (!victim) {
            return res.status(404).json({error:"Tovar ne naiden"})
        }

        if (victim.userId !==req.user.id) {
            return res.status(403).json({error:"Нельзя удалить не свой объект"})
        }
        db.prepare("DELETE FROM items WHERE id=?").run(id)
        return res.status(200).json({error:"Успешно удалено"})
    } catch (error) {
        console.error(error)
        return res.status(500).json({error:"chto-to ne tak"})
    }
})

app.get("/api/items", (req,res)=>{
    try{
        const items = db.prepare(
            "SELECT * FROM items ORDER BY creareAt DESC"
        ).all()
        return res.status(200).json(items)
    } catch (err){
        console.error(err)
        return res.status(500).json({error:"Failed to fetch"})
    }
})

app.post("/api/items", auth, (req,res)=>{
    console.log(req.body)
    try{
        const {title, description, price, imageUrl} = req.body

        if(!title || !title.trim()){
            return res.status(400).json({error: "Название отсудствует"})
        }
        if(!description || !description.trim()){
            return res.status(400).json({error: "Описание отсудствует"})
        }
        if(!price || price<=0){
            return res.status(400).json({error: "Цена отсудствует"})
        }

        const info = db.prepare(`
            INSERT INTO items (title,description,price,imageUrl, userId, username, highestBid, bidCount)
            VALUES(?,?,?,?,?, ?, NULL, 0)
            `).run(title.trim(),description.trim(), parseFloat(price), imageUrl||null, req.user.id, req.user.username)

        const newItem = db.prepare("SELECT * FROM items WHERE id = ?").get(info.lastInsertRowid)
        return res.status(201).json(newItem)
    } catch(err){
        console.error(err)
        return res.status(500).json({error:"Failed to fetch"})
    }
});

app.listen(PORT)