// V1 - Seed SDLC Phases
// Creates the 5 core SDLC phase nodes with ordering

UNWIND [['plan', 1], ['build', 2], ['verify', 3], ['operate', 4], ['improve', 5]] AS p
MERGE (ph:Phase {name: p[0]})
SET ph.order = p[1], ph.schema_version = '1.0';

