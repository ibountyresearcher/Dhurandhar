'use strict';
/**
 * core/reporter/ReportSaver.js
 * Auto-saves scan reports to disk after each scan completes.
 *
 * Saves 3 files with timestamp prefix:
 *   <timestamp>_complete.json  — full results + summary (all PASS/FAIL/SKIP)
 *   <timestamp>_results.csv    — CSV of all results
 *   <timestamp>_fail_report.md — detailed markdown of FAIL entries with request/response
 */

const fs   = require('fs');
const path = require('path');
const os   = require('os');
const { toCSV, toFailReport, summarize } = require('../../reporter');

/**
 * Save selected report formats to disk.
 *
 * @param {object[]} results      - full scan results array
 * @param {object[]} requestLog   - request log (FAIL-matched entries)
 * @param {object}   summary      - pre-computed summary (from summarize())
 * @param {string}   savePath     - directory to save reports into
 * @param {string}   [uatUrl]     - UAT URL for cURL substitution in FAIL report
 * @param {string[]} [formats]    - which files to save: ['json','csv','md'] (default: all three)
 * @returns {{ ok: boolean, files: string[], error?: string }}
 */
function saveReports(results, requestLog, summary, savePath, uatUrl, formats) {
    try {
        const fmts = Array.isArray(formats) && formats.length > 0
            ? formats
            : ['json', 'csv', 'md'];

        // Ensure directory exists
        if (!fs.existsSync(savePath)) {
            fs.mkdirSync(savePath, { recursive: true });
        }

        const ts = new Date().toISOString()
            .replace(/:/g, '-')
            .replace(/\..+/, '')
            .replace('T', '_');

        const files = [];

        // ── 1. JSON report ───────────────────────────────────────────────────────
        if (fmts.includes('json')) {
            const jsonFile = path.join(savePath, `${ts}_complete.json`);
            fs.writeFileSync(jsonFile, JSON.stringify({
                generated_at: new Date().toISOString(),
                summary,
                results
            }, null, 2), 'utf8');
            files.push(jsonFile);
        }

        // ── 2. CSV report ────────────────────────────────────────────────────────
        if (fmts.includes('csv')) {
            const csvFile = path.join(savePath, `${ts}_results.csv`);
            fs.writeFileSync(csvFile, toCSV(results), 'utf8');
            files.push(csvFile);
        }

        // ── 3. FAIL markdown report ──────────────────────────────────────────────
        if (fmts.includes('md')) {
            const failFile = path.join(savePath, `${ts}_fail_report.md`);
            fs.writeFileSync(failFile, toFailReport(results, requestLog, uatUrl || ''), 'utf8');
            files.push(failFile);
        }

        return { ok: true, files, save_path: savePath };

    } catch (err) {
        return { ok: false, files: [], error: err.message };
    }
}

/**
 * Resolve save path — supports:
 *   - absolute path  → use as-is
 *   - relative path  → relative to CWD
 *   - empty/null     → default to <cwd>/reports/
 *
 * @param {string} inputPath
 * @returns {string} resolved absolute path
 */
function resolveSavePath(inputPath) {
    if (!inputPath || !inputPath.trim()) {
        return path.join(os.homedir(), 'Documents', 'Dhurandhar_Security_Reports');
    }
    const p = inputPath.trim();
    return path.isAbsolute(p) ? p : path.join(process.cwd(), p);
}

module.exports = { saveReports, resolveSavePath };
