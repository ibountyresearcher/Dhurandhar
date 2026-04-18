'use strict';
/**
 * core/ai/AIExplanationService.js
 * Post-processes scan results for AI-layer presentation.
 * DOES NOT alter raw results — only formats/annotates for display.
 *
 * AI role: output formatting + natural-language summaries.
 * Raw scan results remain authoritative and unmodified.
 */

'use strict';

const { toJIRA, toCSV, toFailReport, summarize } = require('../../reporter');

/**
 * Post-process scan output per AI config instructions.
 *
 * @param {object[]} results    - raw scan results (never mutated)
 * @param {object[]} requestLog - request log
 * @param {object}   aiConfig   - normalized AI config
 * @param {string}   uatUrl     - UAT base URL for cURL
 * @returns {{ summary, filtered_results, formatted_output, format }}
 */
function postProcess(results, requestLog, aiConfig, uatUrl) {
    if (!aiConfig) aiConfig = {};

    // Raw results are authoritative
    const rawSummary = summarize(results);

    // Apply result filter (does not mutate results)
    let filtered = results;
    if (aiConfig.result_filter === 'FAILED_ONLY') {
        filtered = results.filter(r => r.result === 'FAIL');
    } else if (aiConfig.result_filter === 'PASSED_ONLY') {
        filtered = results.filter(r => r.result === 'PASS');
    }

    // Apply category filter
    if (aiConfig.categories && aiConfig.categories.length > 0) {
        filtered = filtered.filter(r => aiConfig.categories.includes(r.category));
    }

    // Apply path filters
    if (aiConfig.include_paths && aiConfig.include_paths.length > 0) {
        filtered = filtered.filter(r =>
            aiConfig.include_paths.some(p => r.route && r.route.includes(p))
        );
    }
    if (aiConfig.exclude_paths && aiConfig.exclude_paths.length > 0) {
        filtered = filtered.filter(r =>
            !aiConfig.exclude_paths.some(p => r.route && r.route.includes(p))
        );
    }

    // Generate formatted output per requested format
    let formattedOutput = null;
    const format = aiConfig.output_format || 'DEFAULT';

    if (format === 'JIRA') {
        formattedOutput = toJIRA(filtered, requestLog, uatUrl);
    } else if (format === 'CSV') {
        formattedOutput = toCSV(filtered);
    } else if (format === 'MARKDOWN') {
        formattedOutput = toFailReport(filtered, requestLog, uatUrl);
    } else if (format === 'JSON') {
        formattedOutput = JSON.stringify(filtered, null, 2);
    }

    return {
        raw_summary:      rawSummary,
        filtered_summary: summarize(filtered),
        filtered_results: filtered,
        formatted_output: formattedOutput,
        format,
        ai_applied: {
            categories:    aiConfig.categories    || null,
            result_filter: aiConfig.result_filter || 'ALL',
            output_format: format,
            include_paths: aiConfig.include_paths || [],
            exclude_paths: aiConfig.exclude_paths || []
        }
    };
}

/**
 * Build a natural-language AI summary of the scan for display.
 */
function buildAISummary(rawSummary, aiConfig, instruction) {
    const lines = [];
    if (instruction) {
        lines.push(`[AI] Instruction applied: "${instruction}"`);
    }
    lines.push(`[AI] Scan complete — ${rawSummary.total} tests run: ${rawSummary.pass} passed, ${rawSummary.fail} failed, ${rawSummary.skip} skipped`);
    if (aiConfig && aiConfig.categories) {
        lines.push(`[AI] Category filter active: ${aiConfig.categories.join(', ')}`);
    }
    if (rawSummary.fail > 0) {
        const topCats = Object.entries(rawSummary.byCategory || {})
            .filter(([, v]) => v.FAIL > 0)
            .sort(([, a], [, b]) => b.FAIL - a.FAIL)
            .slice(0, 3)
            .map(([k, v]) => `${k}(${v.FAIL})`);
        if (topCats.length > 0) {
            lines.push(`[AI] Top failure categories: ${topCats.join(', ')}`);
        }
    } else {
        lines.push(`[AI] No security failures detected.`);
    }
    return lines.join('\n');
}

module.exports = { postProcess, buildAISummary };
