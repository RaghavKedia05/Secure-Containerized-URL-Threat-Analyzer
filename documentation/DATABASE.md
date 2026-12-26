# Database schema

```mermaid
erDiagram
    USERS ||--o{ ANALYSES : requests
    USERS ||--o{ AUDIT_EVENTS : generates
    USERS {
        int id PK
        string email UK
        string password_hash
        enum role
        boolean is_active
        datetime created_at
    }
    ANALYSES {
        int id PK
        int user_id FK
        text original_url
        text normalized_url
        string url_host
        string classification
        int threat_score
        int malicious
        int suspicious
        int harmless
        int undetected
        json vendor_results
        datetime created_at
    }
    AUDIT_EVENTS {
        int id PK
        int user_id FK
        string action
        string resource_type
        string resource_id
        json details
        datetime created_at
    }
```

Database migrations are authoritative; application startup does not create or mutate tables automatically.
