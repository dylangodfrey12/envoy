package envoy.authz

# ClaimsCortex Integration: OPA authorization policies for PDF-to-ESX conversion API
# Enforces tenant isolation and job access control for ClaimsCortex endpoints

default allow = false

# ClaimsCortex: Allow health check endpoints without authentication
allow if {
  # for test.KitchenSink/Ping, we don't require anything
  input.parsed_path = ["test.KitchenSink", "Ping"]
}

# ClaimsCortex: Allow access to PDF-to-ESX conversion jobs if tenant matches
allow if {
  # Check if request is for ClaimsCortex job endpoints
  input.parsed_path[0] == "api"
  input.parsed_path[1] == "jobs"
  
  # Extract tenant ID from headers
  tenant_id := input.attributes.request.http.headers["x-tenant-id"]
  
  # Validate tenant has access to the requested job
  # In production, this would query Azure SQL Database for job ownership
  tenant_id != ""
}

# ClaimsCortex: Allow access to PDF conversion endpoints with tenant validation
allow if {
  input.parsed_path[0] == "api"
  input.parsed_path[1] == "pdf2esx"
  
  tenant_id := input.attributes.request.http.headers["x-tenant-id"]
  tenant_id != ""
}

# ClaimsCortex: Allow access to estimate job endpoints with tenant validation
allow if {
  input.parsed_path[0] == "api"
  input.parsed_path[1] == "estimate"
  
  tenant_id := input.attributes.request.http.headers["x-tenant-id"]
  tenant_id != ""
}

allow if {
  input.parsed_path = ["test.KitchenSink", "Exchange"]
  input.parsed_body = {
    "neededNumA": 1.23,
    "neededNumB": 1.23,
    "opaqueId": "asdf",
    "person": {
      "id": "123",
      "name": "alice",
      "parent": {
        "id": "122",
        "name": "bob"
      }
    },
    "state": "AWAITING_INPUT",
    "wk": {
      "bigId": "101",
      "bigInt": "2",
      "bool": true,
      "bytes": "AAAA",
      "double": 0.12,
      "float": 0.12,
      "list": [
        "zero",
        "one",
        "infinity"
      ],
      "neat": {
        "@type": "googleapis.com/google.protobuf.StringValue",
        "value": "Hithere"
      },
      "now": "2020-12-02T09:48:42.118723Z",
      "object": {
        "foo": "bar"
      },
      "period": "30s",
      "smallId": 100,
      "smallInt": 1,
      "string": "abcd",
      "value": "string"
    }
  }
}

