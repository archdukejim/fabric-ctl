"""The tables of fabric's own database (manual 1.9.8.16), as numbered steps: each runs once, in its own
transaction, and is recorded in schema_step. A release adds steps at the end and never changes one: an install that ran
it would not run it again."""

# step 1: a person's theme and the site's (1.8.6.16)
STEPS = (
    """
CREATE TABLE person_theme (
    person text PRIMARY KEY, theme jsonb NOT NULL, saved_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE site_theme (
    site text PRIMARY KEY, theme jsonb NOT NULL, saved_at timestamptz NOT NULL DEFAULT now(), saved_by text NOT NULL);
""",
)
