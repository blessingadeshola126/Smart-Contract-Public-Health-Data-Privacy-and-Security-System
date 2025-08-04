# Smart Contract Public Health Data Privacy and Security System

A comprehensive blockchain-based system for managing health data privacy, security, and compliance using Stacks smart contracts written in Clarity.

## System Overview

This system consists of five interconnected smart contracts that work together to ensure proper handling of sensitive health information:

### 1. Patient Consent Management Contract (`patient-consent.clar`)
- Manages patient consent preferences for data usage
- Tracks consent status for different types of data access
- Allows patients to grant, revoke, or modify consent
- Maintains audit trail of consent changes

### 2. Data Anonymization Verification Contract (`data-anonymization.clar`)
- Verifies that health data has been properly anonymized
- Tracks anonymization methods and verification status
- Ensures compliance with anonymization standards
- Maintains records of anonymization processes

### 3. Data Breach Incident Reporting Contract (`breach-reporting.clar`)
- Records and tracks data breach incidents
- Manages incident response workflows
- Tracks affected patients and data types
- Maintains incident resolution status

### 4. Data Usage Audit Trail Contract (`audit-trail.clar`)
- Monitors and logs all health data access events
- Tracks who accessed data, when, and for what purpose
- Maintains comprehensive audit logs
- Supports compliance reporting

### 5. Cross-Border Data Transfer Compliance Contract (`cross-border-compliance.clar`)
- Ensures international data transfer compliance
- Tracks transfer approvals and jurisdictional requirements
- Manages compliance with various international regulations
- Maintains transfer audit trails

## Key Features

- **Patient-Centric Control**: Patients maintain full control over their data consent preferences
- **Comprehensive Auditing**: Every data access and transfer is logged and auditable
- **Breach Response**: Automated incident reporting and tracking system
- **Compliance Management**: Built-in support for international privacy regulations
- **Anonymization Verification**: Ensures proper data anonymization before research use

## Technical Architecture

### Data Types
- Patient records with consent preferences
- Anonymization verification records
- Breach incident reports
- Audit trail entries
- Cross-border transfer records

### Access Control
- Role-based permissions (patients, healthcare providers, researchers, auditors)
- Multi-level authorization for sensitive operations
- Time-based access controls

### Security Features
- Immutable audit trails
- Cryptographic verification of data integrity
- Role-based access control
- Automated compliance checking

## Contract Interactions

While contracts are designed to be independent, they work together to provide comprehensive health data privacy protection:

1. **Consent Check**: Before any data access, consent status is verified
2. **Anonymization Verification**: Research data must be verified as properly anonymized
3. **Audit Logging**: All data access events are automatically logged
4. **Breach Reporting**: Any unauthorized access triggers incident reporting
5. **Transfer Compliance**: Cross-border transfers require compliance verification

## Getting Started

### Prerequisites
- Clarinet CLI installed
- Node.js and npm for testing
- Basic understanding of Clarity smart contracts

### Installation
\`\`\`bash
git clone <repository-url>
cd health-privacy-system
npm install
clarinet check
\`\`\`

### Testing
\`\`\`bash
npm test
\`\`\`

### Deployment
\`\`\`bash
clarinet deploy
\`\`\`

## Usage Examples

### Patient Consent Management
\`\`\`clarity
;; Grant consent for research use
(contract-call? .patient-consent grant-consent u1 "research" true)

;; Revoke consent
(contract-call? .patient-consent revoke-consent u1 "research")
\`\`\`

### Data Access Auditing
\`\`\`clarity
;; Log data access event
(contract-call? .audit-trail log-access u1 'SP123... "research-analysis")
\`\`\`

### Breach Reporting
\`\`\`clarity
;; Report data breach incident
(contract-call? .breach-reporting report-incident "unauthorized-access" u100 "high")
\`\`\`

## Compliance Standards

This system is designed to support compliance with:
- HIPAA (Health Insurance Portability and Accountability Act)
- GDPR (General Data Protection Regulation)
- PIPEDA (Personal Information Protection and Electronic Documents Act)
- Other international health data privacy regulations

## Security Considerations

- All sensitive operations require proper authorization
- Audit trails are immutable and tamper-proof
- Patient consent is cryptographically verified
- Cross-border transfers follow strict compliance protocols

## Contributing

Please read our contributing guidelines and ensure all tests pass before submitting pull requests.

## License

This project is licensed under the MIT License - see the LICENSE file for details.
