const { Client } = require('pg');

const connectionString = process.env.SUPABASE_DB_URL;
if (!connectionString) {
  console.error('FATAL: SUPABASE_DB_URL environment variable is required');
  console.error('Set it to: postgresql://<user>:<pass>@<host>:<port>/<db>?pgbouncer=true');
  process.exit(1);
}

const client = new Client({ connectionString });

async function migrate() {
  try {
    await client.connect();
    console.log("Connected to Supabase.");

    console.log("Altering scan_jobs...");
    await client.query(`
      ALTER TABLE scan_jobs 
      ADD COLUMN IF NOT EXISTS is_pinned BOOLEAN DEFAULT FALSE,
      ADD COLUMN IF NOT EXISTS user_note TEXT;
    `);
    console.log("scan_jobs altered successfully.");

    console.log("Creating finding_feedback table...");
    await client.query(`
      CREATE TABLE IF NOT EXISTS finding_feedback (
        id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
        scan_job_id UUID REFERENCES scan_jobs(id) ON DELETE CASCADE,
        repo_hash TEXT NOT NULL,
        rule_type TEXT NOT NULL,
        file_path TEXT,
        verdict TEXT NOT NULL CHECK (verdict IN ('LIKE', 'DISLIKE')),
        reason TEXT,
        comment TEXT,
        created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
      );
    `);
    console.log("finding_feedback created successfully.");

    console.log("Migration complete!");
  } catch (e) {
    console.error("Migration failed:", e);
    process.exit(1);
  } finally {
    await client.end();
  }
}

migrate();
