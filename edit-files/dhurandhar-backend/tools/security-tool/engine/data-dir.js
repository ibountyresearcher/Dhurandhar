'use strict';

const os = require('os');
const path = require('path');

function appDataRoot() {
    if (process.env.DHURANDHAR_DATA_DIR) return process.env.DHURANDHAR_DATA_DIR;
    if (process.platform === 'darwin') {
        return path.join(os.homedir(), 'Library', 'Application Support', 'Dhurandhar');
    }
    if (process.platform === 'win32') {
        return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'Dhurandhar');
    }
    return path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), '.local', 'share'), 'Dhurandhar');
}

function securityDataPath(...parts) {
    return path.join(appDataRoot(), 'security-tool', ...parts);
}

module.exports = { securityDataPath };
