export type Role = 'OWNER' | 'ADMIN' | 'SECURITY_ENGINEER' | 'DEVELOPER' | 'VIEWER';

export interface User {
  id: string;
  email: string;
  name: string;
  avatarUrl?: string;
  createdAt: string;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
}

export interface Repository {
  id: string;
  organizationId: string;
  githubRepositoryId: number;
  owner: string;
  name: string;
  fullName: string;
  defaultBranch: string;
  visibility: string;
  language: string;
  archived: boolean;
  lastCommitSha?: string;
  lastScanAt?: string;
  riskScore: number;
  riskGrade: string;
  createdAt: string;
  updatedAt: string;
}

export type ScanStatus =
  | 'QUEUED'
  | 'CLONING'
  | 'ANALYZING'
  | 'GENERATING_SBOM'
  | 'SCANNING_VULNERABILITIES'
  | 'SCANNING_SECRETS'
  | 'ANALYZING_LICENSES'
  | 'EVALUATING_POLICIES'
  | 'CALCULATING_RISK'
  | 'GENERATING_REPORT'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED';

export interface Scan {
  id: string;
  organizationId: string;
  repositoryId: string;
  commitSha: string;
  branch: string;
  trigger: string;
  triggeredBy?: string;
  status: ScanStatus;
  progress: number;
  currentStep?: string;
  errorMessage?: string;
  riskScore: number;
  riskGrade: string;
  policyStatus: 'PASS' | 'WARN' | 'FAIL';
  queuedAt: string;
  startedAt?: string;
  completedAt?: string;
  durationMs?: number;
}

export interface Dependency {
  id: string;
  scanId: string;
  repositoryId: string;
  ecosystem: string;
  name: string;
  version: string;
  scope: 'DIRECT' | 'TRANSITIVE';
  packageUrl: string;
  licenses: string[];
  sourceFile: string;
}

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type FindingStatus = 'OPEN' | 'ACKNOWLEDGED' | 'SUPPRESSED' | 'RESOLVED' | 'FALSE_POSITIVE';

export interface VulnerabilityFinding {
  id: string;
  organizationId: string;
  repositoryId: string;
  scanId: string;
  packageName: string;
  installedVersion: string;
  ecosystem: string;
  packageUrl: string;
  vulnerabilityId: string;
  aliases: string[];
  severity: Severity;
  cvssScore?: number;
  cvssVector?: string;
  summary: string;
  description?: string;
  affectedRange?: string;
  fixedVersion?: string;
  source: string;
  status: FindingStatus;
  fingerprint: string;
  isNewInPr?: boolean;
  createdAt: string;
}

export interface SecretFinding {
  id: string;
  organizationId: string;
  repositoryId: string;
  scanId: string;
  ruleId: string;
  description: string;
  file: string;
  startLine: number;
  endLine: number;
  commitSha?: string;
  fingerprint: string;
  redactedValue: string;
  entropy?: number;
  status: FindingStatus;
  isNewInPr?: boolean;
  createdAt: string;
}

export interface LicenseFinding {
  id: string;
  organizationId: string;
  repositoryId: string;
  scanId: string;
  packageName: string;
  packageVersion: string;
  packageUrl: string;
  spdxId: string;
  category: 'ALLOWED' | 'REVIEW_REQUIRED' | 'FORBIDDEN' | 'UNKNOWN';
  sourceFile: string;
  createdAt: string;
}

export interface Policy {
  id: string;
  organizationId: string;
  name: string;
  description: string;
  isDefault: boolean;
  failOnCritical: boolean;
  maxHighAllowed: number;
  failOnSecrets: boolean;
  failOnForbiddenLicenses: boolean;
  maxRiskScore: number;
  warnOnUnknownLicense: boolean;
  failOnlyOnNewFindings: boolean;
  allowedLicenses: string[];
  forbiddenLicenses: string[];
}

export interface AuditLog {
  id: string;
  organizationId: string;
  actor: string;
  action: string;
  resourceType: string;
  resourceId: string;
  metadata?: Record<string, any>;
  ipAddress?: string;
  createdAt: string;
}

export interface DashboardStats {
  totalRepositories: number;
  riskDistribution: { A: number; B: number; C: number; D: number; F: number };
  criticalVulns: number;
  highVulns: number;
  exposedSecrets: number;
  recentScans: Scan[];
  healthGrade: string;
}
