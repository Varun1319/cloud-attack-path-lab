#!/usr/bin/env python3
"""Count what Cartography actually loaded, so an empty hardened result can be trusted.

Cartography's rules only list principals that match, so "no hardened role flagged" means nothing if the
sync never loaded the hardened roles or their policies. This asks the graph directly and prints JSON for
analysis/score_cartography.py --control.

    python3 analysis/cartography_control.py > results/raw/cartography_control.json

Needs the `neo4j` package (installed with cartography). Env: NEO4J_URI (default bolt://localhost:7687),
NEO4J_USER and NEO4J_PASSWORD (only if your database has auth on).
"""
import json
import os
import sys

from neo4j import GraphDatabase

PREFIX = os.environ.get("HARDENED_PREFIX", "lab-hard-")

COUNT_HARDENED = "MATCH (p:AWSPrincipal) WHERE p.name STARTS WITH $prefix RETURN count(p) AS n"
COUNT_BASELINE = (
    "MATCH (p:AWSPrincipal) WHERE p.name STARTS WITH 'lab-' AND NOT p.name STARTS WITH $prefix "
    "RETURN count(p) AS n"
)
# Start roles that have at least one policy statement in the graph: proves policies, not only roles, loaded.
COUNT_START_WITH_STATEMENTS = (
    "MATCH (p:AWSPrincipal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement) "
    "WHERE p.name STARTS WITH $prefix AND p.name ENDS WITH '-start' RETURN count(DISTINCT p) AS n"
)


def one(session, query, **params):
    return session.run(query, **params).single()["n"]


def main():
    uri = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
    pw = os.environ.get("NEO4J_PASSWORD")
    auth = (os.environ.get("NEO4J_USER", "neo4j"), pw) if pw else None
    driver = GraphDatabase.driver(uri, auth=auth)
    try:
        driver.verify_connectivity()
        with driver.session() as s:
            out = {
                "hardened_principals": one(s, COUNT_HARDENED, prefix=PREFIX),
                "baseline_principals": one(s, COUNT_BASELINE, prefix=PREFIX),
                "hardened_start_roles_with_statements": one(s, COUNT_START_WITH_STATEMENTS, prefix=PREFIX),
            }
    finally:
        driver.close()
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    sys.exit(main())
