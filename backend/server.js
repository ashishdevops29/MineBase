// --- IMPORTS ---
require('dotenv').config(); // Loads environment variables from a .env file
const express = require('express');
const http = require('http'); // Required for WebSocket server
const WebSocket = require('ws'); // WebSocket library
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { check, validationResult } = require('express-validator');
const { spawn } = require('child_process'); // Import for managing processes

// --- APP INITIALIZATION ---
const app = express();
const server = http.createServer(app); // Create an HTTP server from the Express app
const wss = new WebSocket.Server({ server }); // Create a WebSocket server on top of the HTTP server
const PORT = process.env.PORT || 3000;
const corsOptions = {
  origin: 'minebase.bisht.sbs',
  optionsSuccessStatus: 200
};
app.use(cors(corsOptions));

// --- IN-MEMORY PROCESS STORE ---
const runningServers = {};
const clients = new Map(); // Store WebSocket clients

// --- MIDDLEWARE ---
app.use(cors());
app.use(express.json());

// --- DATABASE CONNECTION ---
const connectDB = async () => {
    try {
        await mongoose.connect(process.env.MONGO_URI, {
            useNewUrlParser: true,
            useUnifiedTopology: true,
        });
        console.log('MongoDB connected successfully.');
    } catch (err) {
        console.error('MongoDB connection error:', err.message);
        process.exit(1);
    }
};
connectDB();

// --- MONGOOSE MODELS ---
const User = mongoose.model('User', new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    createdAt: { type: Date, default: Date.now }
}));
const Server = mongoose.model('Server', new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    name: { type: String, required: true },
    status: { type: String, default: 'Offline' },
    createdAt: { type: Date, default: Date.now }
}));

// --- WEBSOCKET CONNECTION HANDLING ---
wss.on('connection', (ws, req) => {
    // Extract token from the connection URL, e.g., ws://localhost:3000?token=YOUR_JWT
    const token = new URLSearchParams(req.url.slice(1)).get('token');
    if (!token) {
        ws.close(1008, 'Token not provided');
        return;
    }

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const userId = decoded.user.id;
        clients.set(userId, ws); // Associate WebSocket connection with userId
        console.log(`WebSocket client connected for user: ${userId}`);

        ws.on('close', () => {
            clients.delete(userId);
            console.log(`WebSocket client disconnected for user: ${userId}`);
        });

        ws.on('error', (error) => {
            console.error('WebSocket error:', error);
        });

    } catch (err) {
        ws.close(1008, 'Invalid token');
    }
});

// Function to send a message to a specific user
const sendToUser = (userId, message) => {
    const client = clients.get(userId.toString());
    if (client && client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(message));
    }
};

// --- AUTHENTICATION MIDDLEWARE ---
const auth = (req, res, next) => {
    const token = req.header('x-auth-token');
    if (!token) return res.status(401).json({ msg: 'No token, authorization denied' });
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded.user;
        next();
    } catch (err) {
        res.status(401).json({ msg: 'Token is not valid' });
    }
};

// --- API ROUTES ---

// 1. Authentication Routes (No changes here)
const authRouter = express.Router();
// ... (signup, login, me routes remain the same)
authRouter.post('/signup', [check('username').not().isEmpty(), check('email').isEmail(), check('password').isLength({ min: 6 })], async (req, res) => { /* ... */ });
authRouter.post('/login', [check('email').isEmail(), check('password').exists()], async (req, res) => { /* ... */ });
authRouter.get('/me', auth, async (req, res) => { /* ... */ });
app.use('/api/auth', authRouter);

// 2. Server Management Routes (Updated for WebSocket integration)
const serversRouter = express.Router();

serversRouter.get('/', auth, async (req, res) => {
    try {
        const servers = await Server.find({ user: req.user.id });
        res.json(servers);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

serversRouter.post('/', [auth, [check('name', 'Server name is required').not().isEmpty()]], async (req, res) => {
    try {
        const newServer = new Server({ name: req.body.name, user: req.user.id });
        const server = await newServer.save();
        res.json(server);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

serversRouter.post('/:id/start', auth, async (req, res) => {
    try {
        let server = await Server.findById(req.params.id);
        if (!server || server.user.toString() !== req.user.id) return res.status(404).json({ msg: 'Server not found' });
        if (runningServers[server.id]) return res.status(400).json({ msg: 'Server is already running' });

        const serverProcess = spawn('ping', ['-c', '300', 'localhost']);
        runningServers[server.id] = serverProcess;

        serverProcess.stdout.on('data', (data) => {
            const logMessage = `[${server.name} LOG]: ${data}`;
            console.log(logMessage);
            // Send live console output via WebSocket
            sendToUser(req.user.id, { type: 'log', serverId: server.id, message: logMessage });
        });

        serverProcess.on('close', async (code) => {
            console.log(`Server ${server.name} process exited with code ${code}`);
            delete runningServers[server.id];
            const updatedServer = await Server.findByIdAndUpdate(server.id, { status: 'Offline' }, { new: true });
            // Push status update via WebSocket
            sendToUser(req.user.id, { type: 'status_update', server: updatedServer });
        });
        
        server.status = 'Online';
        await server.save();
        sendToUser(req.user.id, { type: 'status_update', server });
        res.json(server);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

serversRouter.post('/:id/stop', auth, async (req, res) => {
    try {
        let server = await Server.findById(req.params.id);
        if (!server || server.user.toString() !== req.user.id) return res.status(404).json({ msg: 'Server not found' });
        const serverProcess = runningServers[server.id];
        if (!serverProcess) return res.status(400).json({ msg: 'Server is not running' });

        serverProcess.kill(); // This will trigger the 'close' event
        delete runningServers[server.id];

        server.status = 'Offline';
        await server.save();
        sendToUser(req.user.id, { type: 'status_update', server });
        res.json(server);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

serversRouter.delete('/:id', auth, async (req, res) => {
    try {
        let server = await Server.findById(req.params.id);
        if (!server || server.user.toString() !== req.user.id) return res.status(404).json({ msg: 'Server not found' });

        if (runningServers[server.id]) {
            runningServers[server.id].kill();
            delete runningServers[server.id];
        }

        await Server.findByIdAndRemove(server.id);
        sendToUser(req.user.id, { type: 'server_deleted', serverId: server.id });
        res.json({ msg: 'Server removed' });
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});
app.use('/api/servers', serversRouter);

// 3. Account Management Routes (No changes here)
const accountRouter = express.Router();
// ... (details, password routes remain the same)
accountRouter.put('/details', [auth, [check('username').not().isEmpty()]], async (req, res) => { /* ... */ });
accountRouter.put('/password', [auth, [check('newPassword').isLength({ min: 6 })]], async (req, res) => { /* ... */ });
app.use('/api/account', accountRouter);

// 4. Support Route (No changes here)
app.post('/api/support/ticket', [auth, [check('subject').not().isEmpty(), check('message').not().isEmpty()]], async (req, res) => { /* ... */ });

// --- SERVER START ---
// Use the http server to listen, not the express app
server.listen(PORT, () => console.log(`Server (HTTP & WebSocket) started on port ${PORT}`));

// --- Re-pasting the unchanged Authentication and Account routes for completeness ---
authRouter.post('/signup', [
    check('username', 'Username is required').not().isEmpty(),
    check('email', 'Please include a valid email').isEmail(),
    check('password', 'Password must be 6 or more characters').isLength({ min: 6 })
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    const { username, email, password } = req.body;
    try {
        let user = await User.findOne({ email });
        if (user) return res.status(400).json({ msg: 'User already exists' });
        user = new User({ username, email, password });
        const salt = await bcrypt.genSalt(10);
        user.password = await bcrypt.hash(password, salt);
        await user.save();
        const payload = { user: { id: user.id } };
        jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '5h' }, (err, token) => {
            if (err) throw err;
            res.json({ token });
        });
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server error');
    }
});
authRouter.post('/login', [
    check('email', 'Please include a valid email').isEmail(),
    check('password', 'Password is required').exists()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    const { email, password } = req.body;
    try {
        let user = await User.findOne({ email });
        if (!user) return res.status(400).json({ msg: 'Invalid credentials' });
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ msg: 'Invalid credentials' });
        const payload = { user: { id: user.id } };
        jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '5h' }, (err, token) => {
            if (err) throw err;
            res.json({ token });
        });
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server error');
    }
});
authRouter.get('/me', auth, async (req, res) => {
    try {
        const user = await User.findById(req.user.id).select('-password');
        res.json(user);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});
accountRouter.put('/details', [auth, [check('username', 'Username is required').not().isEmpty()]], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    try {
        const user = await User.findById(req.user.id);
        user.username = req.body.username;
        await user.save();
        res.json(user);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});
accountRouter.put('/password', [auth, [check('newPassword', 'New password must be 6 or more characters').isLength({ min: 6 })]], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    try {
        const user = await User.findById(req.user.id);
        const salt = await bcrypt.genSalt(10);
        user.password = await bcrypt.hash(req.body.newPassword, salt);
        await user.save();
        res.json({ msg: 'Password updated successfully' });
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});
app.post('/api/support/ticket', [auth, [
    check('subject', 'Subject is required').not().isEmpty(),
    check('message', 'Message is required').not().isEmpty()
]], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
    const { subject, message } = req.body;
    try {
        console.log('--- New Support Ticket ---');
        console.log(`User: ${req.user.id}`);
        console.log(`Subject: ${subject}`);
        console.log(`Message: ${message}`);
        console.log('--------------------------');
        res.json({ msg: 'Support ticket submitted successfully.' });
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

