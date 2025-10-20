const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const authMiddleware = require('./middleware/auth'); // Import the auth middleware
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// --- Middleware ---
app.use(cors());
app.use(express.json());

// --- Database Connection ---
const connectDB = async () => {
    try {
        await mongoose.connect(process.env.MONGO_URI, {
            useNewUrlParser: true,
            useUnifiedTopology: true,
        });
        console.log('MongoDB connected successfully.');
    } catch (err) {
        console.error('MongoDB connection error:', err.message);
        // Exit process with failure
        process.exit(1);
    }
};
connectDB();

// --- Mongoose User Model ---
const UserSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    createdAt: { type: Date, default: Date.now },
});
const User = mongoose.model('User', UserSchema);

// --- Mongoose Server Model ---
const ServerSchema = new mongoose.Schema({
    owner: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    name: {
        type: String,
        required: true
    },
    status: {
        type: String,
        default: 'Offline' // Can be 'Offline', 'Online', 'Starting', 'Stopping'
    },
    version: {
        type: String,
        default: '1.20.4'
    },
    createdAt: {
        type: Date,
        default: Date.now
    },
});
const Server = mongoose.model('Server', ServerSchema);


// --- API Routes ---

// USER AUTHENTICATION ROUTES
/**
 * @route   POST /api/auth/signup
 * @desc    Register a new user
 * @access  Public
 */
app.post('/api/auth/signup', async (req, res) => {
    const { username, email, password } = req.body;

    try {
        // 1. Check if user already exists
        let user = await User.findOne({ email });
        if (user) {
            return res.status(400).json({ message: 'User with that email already exists.' });
        }
        user = await User.findOne({ username });
        if (user) {
            return res.status(400).json({ message: 'Username is already taken.' });
        }

        // 2. Create new user instance
        user = new User({ username, email, password });

        // 3. Hash password
        const salt = await bcrypt.genSalt(10);
        user.password = await bcrypt.hash(password, salt);

        // 4. Save user to database
        await user.save();

        // 5. Return a JWT token
        const payload = { user: { id: user.id } };
        jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '5h' }, (err, token) => {
            if (err) throw err;
            res.status(201).json({ token });
        });

    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server error');
    }
});

/**
 * @route   POST /api/auth/login
 * @desc    Authenticate user & get token
 * @access  Public
 */
app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        // 1. Check if user exists
        const user = await User.findOne({ email });
        if (!user) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }

        // 2. Compare passwords
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }

        // 3. Return JWT token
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

// MINECRAFT SERVER ROUTES
// These routes are now protected by our authentication middleware.

/**
 * @route   GET /api/servers
 * @desc    Get all servers for the logged-in user
 * @access  Private
 */
app.get('/api/servers', authMiddleware, async (req, res) => {
    try {
        const servers = await Server.find({ owner: req.user.id }).sort({ createdAt: -1 });
        res.json(servers);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

/**
 * @route   POST /api/servers/create
 * @desc    Create a new Minecraft server
 * @access  Private
 */
app.post('/api/servers/create', authMiddleware, async (req, res) => {
    const { serverName, version } = req.body;
    if (!serverName) {
        return res.status(400).json({ msg: 'Please provide a server name' });
    }

    try {
        const newServer = new Server({
            name: serverName,
            version: version || '1.20.4',
            owner: req.user.id
        });

        const server = await newServer.save();
        res.status(201).json(server);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});

/**
 * @route   POST /api/servers/:id/start
 * @desc    Start a specific server (mock functionality)
 * @access  Private
 */
app.post('/api/servers/:id/start', authMiddleware, async (req, res) => {
    try {
        let server = await Server.findById(req.params.id);
        if (!server) {
            return res.status(404).json({ msg: 'Server not found' });
        }

        // Check if the user owns the server
        if (server.owner.toString() !== req.user.id) {
            return res.status(401).json({ msg: 'User not authorized' });
        }

        // --- Mock Logic ---
        // In a real application, this would trigger a command to start the actual
        // Minecraft server process (e.g., via Docker or a shell script).
        // Here, we'll just update the status in the database.
        server.status = 'Starting';
        await server.save();

        // Simulate it coming online after a few seconds
        setTimeout(async () => {
            server.status = 'Online';
            await server.save();
            console.log(`Server ${server.id} is now 'Online'.`);
        }, 5000); // 5 seconds

        res.json({ message: `Server ${server.name} is starting...` });

    } catch (err) {
        console.error(err.message);
        res.status(500).send('Server Error');
    }
});


// --- Server Listener ---
app.listen(PORT, () => {
    console.log(`MineBase backend server running on http://localhost:${PORT}`);
});

