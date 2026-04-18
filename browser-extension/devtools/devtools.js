'use strict';

// Creates the Dhurandhar panel inside Chrome DevTools
chrome.devtools.panels.create(
    '🛡️ Dhurandhar',
    '/icons/icon32.png',
    '/panel/panel.html',
    function(panel) {
        // Panel created — network listener lives in panel.js
    }
);
