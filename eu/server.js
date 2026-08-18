const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const db = new sqlite3.Database('./database.db');

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(session({
    secret: process.env.SESSION_SECRET || 'chave_secreta_padrao',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

// Inicialização do Banco de Dados
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT DEFAULT 'user',
        expiration_date DATETIME
    )`);

    db.get("SELECT * FROM users WHERE username = ?", ['admin'], (err, row) => {
        if (!row) {
            const hash = bcrypt.hashSync('admin123', 10);
            db.run("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", ['admin', hash, 'admin']);
            console.log("Usuário Admin padrão criado: admin / admin123");
        }
    });
});

// Middlewares
function authRequired(req, res, next) {
    if (!req.session.userId) return res.redirect('/login');
    next();
}

function adminRequired(req, res, next) {
    if (req.session.role !== 'admin') return res.status(403).send("Acesso negado.");
    next();
}

// Rotas
app.get('/login', (req, res) => res.render('login', { error: null }));

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    db.get("SELECT * FROM users WHERE username = ?", [username], (err, user) => {
        if (!user || !bcrypt.compareSync(password, user.password)) {
            return res.render('login', { error: 'Usuário ou senha incorretos.' });
        }
        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.role = user.role;

        return res.redirect(user.role === 'admin' ? '/admin' : '/dashboard');
    });
});

app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/login');
});

app.get('/dashboard', authRequired, (req, res) => {
    db.get("SELECT * FROM users WHERE id = ?", [req.session.userId], (err, user) => {
        const now = new Date();
        const expDate = user.expiration_date ? new Date(user.expiration_date) : null;
        const isValid = expDate && expDate > now;
        res.render('dashboard', { user, isValid, expDate });
    });
});

app.get('/download', authRequired, (req, res) => {
    db.get("SELECT * FROM users WHERE id = ?", [req.session.userId], (err, user) => {
        const now = new Date();
        const expDate = user.expiration_date ? new Date(user.expiration_date) : null;

        if (user.role !== 'admin' && (!expDate || expDate <= now)) {
            return res.status(403).send("Seu tempo de acesso a este arquivo expirou.");
        }

        const filePath = path.join(__dirname, 'public', 'downloads', 'arquivo.deb');
        res.download(filePath, 'pacote-instalacao.deb', (err) => {
            if (err) res.status(404).send("Arquivo não encontrado no servidor.");
        });
    });
});

app.get('/admin', authRequired, adminRequired, (req, res) => {
    db.all("SELECT id, username, role, expiration_date FROM users WHERE role != 'admin'", (err, users) => {
        res.render('admin', { users });
    });
});

app.post('/admin/create-user', authRequired, adminRequired, (req, res) => {
    const { username, password, days } = req.body;
    const hash = bcrypt.hashSync(password, 10);
    let expDate = new Date();
    expDate.setDate(expDate.getDate() + parseInt(days || 0));

    db.run("INSERT INTO users (username, password, expiration_date) VALUES (?, ?, ?)", 
        [username, hash, expDate.toISOString()], 
        () => res.redirect('/admin')
    );
});

app.post('/admin/add-days', authRequired, adminRequired, (req, res) => {
    const { userId, days } = req.body;
    db.get("SELECT expiration_date FROM users WHERE id = ?", [userId], (err, user) => {
        if (user) {
            let currentExp = user.expiration_date ? new Date(user.expiration_date) : new Date();
            if (currentExp < new Date()) currentExp = new Date();
            currentExp.setDate(currentExp.getDate() + parseInt(days));

            db.run("UPDATE users SET expiration_date = ? WHERE id = ?", [currentExp.toISOString(), userId], () => {
                res.redirect('/admin');
            });
        }
    });
});

app.listen(PORT, () => console.log(`Servidor rodando na porta ${PORT}`));