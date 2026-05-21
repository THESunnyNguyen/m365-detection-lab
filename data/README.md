# Data

This folder holds the synthetic user seed data for the lab.

## `synthetic_users.csv`

The CSV is the source of truth for the lab's synthetic identities. Each row should represent one user, and the header should describe the attributes you need for the simulations and detections.

Typical fields in a file like this include:

- Display name
- User principal name
- Department
- Privilege tier
- High-value-target flag
- Group membership
- Mailbox or collaboration role

Treat the CSV header as the authoritative schema. Keep the file fully synthetic and safe to publish.

