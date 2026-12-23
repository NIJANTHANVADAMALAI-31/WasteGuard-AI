CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE departments(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE users(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL, full_name text NOT NULL, phone text,
 password_hash text NOT NULL, department_id uuid REFERENCES departments, preferred_language text NOT NULL DEFAULT 'en' CHECK(preferred_language IN('en','ta','ml')),
 status text NOT NULL DEFAULT 'ACTIVE' CHECK(status IN('ACTIVE','DISABLED','LOCKED')), mfa_required boolean NOT NULL DEFAULT false,
 failed_logins int NOT NULL DEFAULT 0, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX users_email_uq ON users(lower(email));
CREATE TABLE roles(id serial PRIMARY KEY, code text NOT NULL UNIQUE);
CREATE TABLE permissions(id serial PRIMARY KEY, code text NOT NULL UNIQUE);
CREATE TABLE role_permissions(role_id int REFERENCES roles, permission_id int REFERENCES permissions, PRIMARY KEY(role_id,permission_id));
CREATE TABLE user_roles(user_id uuid REFERENCES users, role_id int REFERENCES roles, PRIMARY KEY(user_id,role_id));
CREATE TABLE locations(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), parent_id uuid REFERENCES locations, type text NOT NULL CHECK(type IN('STATE','DISTRICT','INDUSTRIAL_AREA')), name text NOT NULL, active boolean NOT NULL DEFAULT true, UNIQUE(parent_id,name));
CREATE TABLE user_locations(user_id uuid REFERENCES users, location_id uuid REFERENCES locations, PRIMARY KEY(user_id,location_id));
CREATE TABLE facilities(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL, authorisation_no text NOT NULL UNIQUE, authorised_until date NOT NULL, address text NOT NULL, active boolean NOT NULL DEFAULT true);
CREATE TABLE facility_capabilities(facility_id uuid REFERENCES facilities, method_code text NOT NULL, PRIMARY KEY(facility_id,method_code));
CREATE TABLE facility_service_areas(facility_id uuid REFERENCES facilities, location_id uuid REFERENCES locations, PRIMARY KEY(facility_id,location_id));
CREATE TABLE facility_users(facility_id uuid REFERENCES facilities, user_id uuid REFERENCES users, PRIMARY KEY(facility_id,user_id));
CREATE TABLE worker_profiles(user_id uuid PRIMARY KEY REFERENCES users, employee_code text NOT NULL UNIQUE, availability text NOT NULL DEFAULT 'UNAVAILABLE' CHECK(availability IN('AVAILABLE','BUSY','UNAVAILABLE')), available_since timestamptz);
CREATE TABLE worker_skills(user_id uuid REFERENCES worker_profiles, method_code text NOT NULL, PRIMARY KEY(user_id,method_code));
CREATE TABLE worker_certifications(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES worker_profiles, name text NOT NULL, certificate_no text NOT NULL, valid_from date NOT NULL, valid_until date NOT NULL, CHECK(valid_until>=valid_from));
CREATE TABLE refresh_tokens(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users, family_id uuid NOT NULL, token_hash text NOT NULL UNIQUE, expires_at timestamptz NOT NULL, used_at timestamptz, revoked_at timestamptz);
CREATE TABLE password_reset_tokens(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users, token_hash text NOT NULL UNIQUE, expires_at timestamptz NOT NULL, used_at timestamptz);
CREATE TABLE mfa_challenges(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users, code_hash text NOT NULL, expires_at timestamptz NOT NULL, attempts int NOT NULL DEFAULT 0, used_at timestamptz);
CREATE TABLE audit_logs(id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), actor_id uuid REFERENCES users, role_code text, action text NOT NULL, object_type text NOT NULL, object_id text, detail jsonb NOT NULL DEFAULT '{}', ip inet);
INSERT INTO roles(code) VALUES('ADMIN'),('SUPERVISOR'),('GOV_OFFICER'),('WORKER'),('FACILITY_OFFICER');
