#!/usr/bin/env python3
"""
graphql_scanner.py — GraphQL introspection, field suggestion, and query depth abuse
Usage: python3 graphql_scanner.py https://target.com/graphql
"""

import sys
import json
import urllib.request

def graphql_query(url, query, variables=None):
    data = json.dumps({"query": query, "variables": variables or {}}).encode()
    req = urllib.request.Request(url, data=data, headers={
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return {"error": e.code}
    except Exception as e:
        return {"error": str(e)[:100]}

def test_introspection(url):
    """Full introspection query."""
    query = """
    {
        __schema {
            queryType { name }
            mutationType { name }
            subscriptionType { name }
            types {
                name
                kind
                fields {
                    name
                    type { name kind ofType { name } }
                }
            }
        }
    }
    """
    result = graphql_query(url, query)
    if "data" in result and result["data"].get("__schema"):
        schema = result["data"]["__schema"]
        print(f"[+] INTROSPECTION ENABLED")
        print(f"    Query: {schema['queryType']['name'] if schema.get('queryType') else 'N/A'}")
        print(f"    Mutation: {schema['mutationType']['name'] if schema.get('mutationType') else 'N/A'}")
        print(f"    Types: {len(schema['types'])}")
        print(f"\n    Key types:")
        for t in schema["types"]:
            if t["kind"] == "OBJECT" and not t["name"].startswith("__"):
                fields = [f["name"] for f in t.get("fields", [])]
                print(f"      {t['name']}: {fields[:8]}")
        return True
    else:
        print(f"[-] Introspection disabled or failed: {result}")
        return False

def test_field_suggestion(url):
    """Field suggestion when introspection is disabled."""
    common_types = ["User", "Post", "Comment", "Account", "Profile", "Order", "Product"]
    print(f"\n[*] Testing field suggestion...")
    for type_name in common_types:
        query = f'{{ __type(name: "{type_name}") {{ name fields {{ name }} }} }}'
        result = graphql_query(url, query)
        if "data" in result and result["data"].get("__type"):
            fields = [f["name"] for f in result["data"]["__type"].get("fields", [])]
            print(f"  [+] {type_name}: {fields}")

def test_query_depth(url):
    """Test query depth DoS."""
    depth = 100
    query = "{ " * depth + "user { id }" + " }" * depth
    result = graphql_query(url, query)
    if "error" not in result:
        print(f"\n[!] Query depth {depth} accepted — potential DoS")
    else:
        print(f"\n[*] Query depth limited: {result['error']}")

def test_aliases(url):
    """Test alias-based batching."""
    aliases = " ".join([f"a{i}: user(id:{i}) {{ id }}" for i in range(1, 20)])
    query = f"{{ {aliases} }}"
    result = graphql_query(url, query)
    if "data" in result:
        print(f"\n[!] Alias batching works — {len(result['data'])} queries in one request")

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <graphql_url>")
        sys.exit(1)

    url = sys.argv[1]
    print(f"[*] GraphQL scanner: {url}")
    print(f"{'='*60}")

    has_introspection = test_introspection(url)
    if not has_introspection:
        test_field_suggestion(url)

    test_query_depth(url)
    test_aliases(url)

if __name__ == "__main__":
    main()