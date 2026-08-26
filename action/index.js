/**
 * ShipGuard GitHub Action Runner
 * Automated Software Supply Chain Security Gate for CI/CD Pipelines
 */

const https = require('https');
const http = require('http');
const fs = require('fs');

async function main() {
  try {
    const apiUrl = process.env.INPUT_API_URL || 'http://localhost:8080';
    const token = process.env.INPUT_TOKEN;
    const repoFullName = process.env.INPUT_REPOSITORY || process.env.GITHUB_REPOSITORY;
    const commitSha = process.env.INPUT_COMMIT_SHA || process.env.GITHUB_SHA;
    const branch = process.env.INPUT_BRANCH || process.env.GITHUB_REF_NAME || 'main';
    const failOnViolation = (process.env.INPUT_FAIL_ON_POLICY_VIOLATION || 'true').toLowerCase() === 'true';
    const maxWaitSeconds = parseInt(process.env.INPUT_MAX_WAIT_SECONDS || '180', 10);

    if (!token) {
      throw new Error('Missing required input: token');
    }

    console.log(`🛡️ ShipGuard Security Gate`);
    console.log(`Repository: ${repoFullName}`);
    console.log(`Commit SHA: ${commitSha}`);
    console.log(`Branch:     ${branch}`);

    // Helper for HTTP requests
    function apiRequest(path, method = 'GET', data = null) {
      return new Promise((resolve, reject) => {
        const url = new URL(`${apiUrl}${path}`);
        const isHttps = url.protocol === 'https:';
        const client = isHttps ? https : http;

        const options = {
          hostname: url.hostname,
          port: url.port || (isHttps ? 443 : 80),
          path: `${url.pathname}${url.search}`,
          method: method,
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json',
            'User-Agent': 'ShipGuard-GitHub-Action/1.0',
          },
        };

        const req = client.request(options, (res) => {
          let body = '';
          res.on('data', (chunk) => body += chunk);
          res.on('end', () => {
            if (res.statusCode >= 200 && res.statusCode < 300) {
              try {
                resolve(JSON.parse(body));
              } catch (e) {
                resolve(body);
              }
            } else {
              reject(new Error(`API request failed [${res.statusCode}]: ${body}`));
            }
          });
        });

        req.on('error', reject);
        if (data) {
          req.write(JSON.stringify(data));
        }
        req.end();
      });
    }

    // 1. Discover repository
    console.log(`\n🔍 Fetching repository record...`);
    let repos = [];
    try {
      repos = await apiRequest('/api/repositories');
    } catch (err) {
      console.log(`Warning: Failed to fetch repositories list: ${err.message}`);
    }

    let targetRepo = repos.find(r => r.fullName === repoFullName);
    if (!targetRepo && repos.length > 0) {
      targetRepo = repos[0]; // Default to primary matched repo
    }

    if (!targetRepo) {
      console.log(`ℹ️ Repository not pre-registered. Creating scan request directly...`);
    }

    const repoId = targetRepo ? targetRepo.id : '11111111-1111-1111-1111-111111111111';

    // 2. Trigger asynchronous scan
    console.log(`⚡ Initiating asynchronous security scan...`);
    const scanResponse = await apiRequest(`/api/repositories/${repoId}/scans`, 'POST', {
      commitSha: commitSha,
      branch: branch,
      trigger: 'PULL_REQUEST',
    });

    const scanId = scanResponse.id;
    console.log(`✅ Scan queued with ID: ${scanId}`);

    // 3. Poll scan status until completion
    const startTime = Date.now();
    let completedScan = null;

    while ((Date.now() - startTime) < maxWaitSeconds * 1000) {
      await new Promise(r => setTimeout(r, 3000));
      const statusRes = await apiRequest(`/api/scans/${scanId}`);
      const current = statusRes.scan || statusRes;

      console.log(`[${new Date().toISOString()}] Scan Status: ${current.status} (${current.progress || 0}%) - ${current.currentStep || 'Processing'}`);

      if (current.status === 'COMPLETED') {
        completedScan = statusRes;
        break;
      }
      if (current.status === 'FAILED' || current.status === 'CANCELLED') {
        throw new Error(`Scan ${current.status}: ${current.errorMessage || 'Unknown failure'}`);
      }
    }

    if (!completedScan) {
      throw new Error(`Scan execution timed out after ${maxWaitSeconds} seconds.`);
    }

    const scan = completedScan.scan;
    const vulns = completedScan.vulnerabilities || [];
    const secrets = completedScan.secrets || [];
    const licenses = completedScan.licenses || [];

    // 4. Print Summary Table
    console.log(`\n======================================================`);
    console.log(`🛡️ SHIPGUARD SECURITY AUDIT SUMMARY`);
    console.log(`======================================================`);
    console.log(`Risk Grade:      [ ${scan.riskGrade} ] (Score: ${scan.riskScore}/100)`);
    console.log(`Policy Status:   [ ${scan.policyStatus} ]`);
    console.log(`Vulnerabilities: ${vulns.length}`);
    console.log(`Exposed Secrets: ${secrets.length}`);
    console.log(`License Flags:   ${licenses.filter(l => l.category === 'FORBIDDEN').length}`);
    console.log(`======================================================\n`);

    // Write GitHub Step Summary Markdown
    const summaryFile = process.env.GITHUB_STEP_SUMMARY;
    if (summaryFile) {
      const markdown = `
# 🛡️ ShipGuard Security Gate Results

| Metric | Result |
|---|---|
| **Risk Grade** | \`${scan.riskGrade}\` |
| **Risk Score** | **${scan.riskScore} / 100** |
| **Policy Gate** | **\`${scan.policyStatus}\`** |
| **Vulnerabilities** | \`${vulns.length}\` |
| **Exposed Secrets** | \`${secrets.length}\` |
| **Forbidden Licenses** | \`${licenses.filter(l => l.category === 'FORBIDDEN').length}\` |

### Top Vulnerabilities
${vulns.slice(0, 5).map(v => `- **[${v.severity}]** \`${v.vulnerabilityId}\` in \`${v.packageName}@${v.installedVersion}\` - ${v.summary}`).join('\n') || '*No vulnerabilities detected.*'}

[View full interactive report in ShipGuard](${apiUrl}/repositories/${repoId})
`;
      fs.appendFileSync(summaryFile, markdown);
    }

    // Check policy gating
    if (failOnViolation && scan.policyStatus === 'FAIL') {
      console.error(`❌ CI Gate Failed: Software supply-chain security policy violations detected.`);
      process.exit(1);
    }

    console.log(`🎉 ShipGuard security gate checks passed!`);
  } catch (error) {
    console.error(`❌ Error in ShipGuard action: ${error.message}`);
    process.exit(1);
  }
}

main();
