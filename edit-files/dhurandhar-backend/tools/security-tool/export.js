'use strict';
/**
 * tools/security-tool/export.js
 * Report export handler for /api/security/export.
 * Owns: CSV, Fail Report, JIRA formats.
 */

const { toCSV, toFailReport, toJIRA } = require('./engine/reporter');

function handle(req, res) {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
        try {
            const { format, results, requestLog, uatUrl } = JSON.parse(body);
            let content, contentType, filename;

            if (format === 'csv') {
                content     = toCSV(results || []);
                contentType = 'text/csv';
                filename    = 'security_report.csv';
            } else if (format === 'fail') {
                content     = toFailReport(results || [], requestLog || [], uatUrl || '');
                contentType = 'text/markdown';
                filename    = 'fail_report.md';
            } else if (format === 'jira') {
                content     = toJIRA(results || [], requestLog || [], uatUrl || '');
                contentType = 'text/plain';
                filename    = 'jira_tickets.txt';
            } else {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'Unknown format' }));
                return;
            }

            res.writeHead(200, {
                'Content-Type':        contentType,
                'Content-Disposition': `attachment; filename="${filename}"`
            });
            res.end(content);
        } catch (e) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
    });
}

module.exports = { handle };
