import inspect
import json
import typing
from pathlib import Path

ROOT = Path(__file__).parent.parent
MOCK = ROOT / "mock_data"


REGISTRY: dict = {}
def tool(description: str, destructive: bool = False):    
    def decorator(fn):                                   
        REGISTRY[fn.__name__] = {
            "fn": fn,                                 
            "description": description,                       
            "destructive": destructive,                        
        }
        return fn                                        
    return decorator                                         


def json_type(t) -> str:
    names = {
        str: "string",
        int: "integer",
        float: "number",
        bool: "boolean",
        dict: "object",
        list: "array",
    }
    return names.get(t, "string")     


def build_schema(fn) -> dict:
    hints = typing.get_type_hints(fn)
    properties = {}
    required = []

    for name, param in inspect.signature(fn).parameters.items():
        properties[name] = {"type": json_type(hints[name])}     
        if param.default is inspect.Parameter.empty:            
            required.append(name)

    return {"type": "object", "properties": properties, "required": required}

def call_tool(name: str, args: dict) -> dict:
    if name not in REGISTRY :
        return {"error": f"unknown tool: {name}"}
 
    fn = REGISTRY[name]["fn"]                               
    schema = build_schema(fn)  
    for param in schema["required"]:                        
            if param not in args:
                return {"error": f"missing argument: {param}"}
    for arg in args:
        if arg not in schema["properties"]:                   
            return {"error": f"unexpected argument: {arg}"}
    try:                                              
            return {"result": fn(**args)}
    except Exception as e:
            return {"error": str(e)} 

IP_REPUTATION = json.loads((MOCK / "ip_reputation.json").read_text())   # load ONCE at the top
IDENTITIES  = json.loads((MOCK / "identities.json").read_text())   # load ONCE at the top
HOSTS  = json.loads((MOCK / "hosts.json").read_text())   # load ONCE at the top
LOGS = [json.loads(line) for line in (MOCK / "logs.jsonl").read_text().splitlines() if line.strip()]

@tool(description="Look up the reputation of an IP address: verdict (malicious/benign), score, categories, country, notes.")
def lookup_ip_reputation(ip: str) -> dict:
    if ip not in IP_REPUTATION:
        raise ValueError(f"unknown ip: {ip}")     # call_tool turns this into {"error": ...}
    return IP_REPUTATION[ip]

@tool(description="Get a user's recent login history: time, ip, country, result (success/failure) and app for each login.")
def get_user_login_history(user: str) -> list:
    users = IDENTITIES["users"]
    if user not in users:
        raise ValueError(f"unknown user: {user}")     # call_tool turns this into {"error": ...}
    return users[user]['login_history']

@tool(description="Get information about a host: type, os, owner, department, criticality, isolation status and scheduled jobs.")
def get_host_info(hostname: str) -> dict:
    if hostname not in HOSTS:
        raise ValueError(f"unknown hostname: {hostname}")     # call_tool turns this into {"error": ...}
    return HOSTS[hostname]

@tool(description="Search security logs by user, host and/or ip. Give at least one. Returns the matching log entries.")
def search_logs(user: str = "", host: str = "", ip: str = "") -> list:
    results = []
    for entry in LOGS:
        values = entry.values()                      # all the values in this log line
        if user and user not in values:
            continue                                 # a user was asked for, and this line doesn't have it
        if host and host not in values:
            continue
        if ip and ip not in values:                              # same pattern
            continue
        results.append(entry)
    return results

@tool(description="Disable a user account so they can no longer log in. DESTRUCTIVE: requires human approval. Give a clear reason.", destructive=True)
def disable_user_account(user: str, reason: str) -> dict:
    if user not in IDENTITIES["users"]:
        raise ValueError(f"unknown user: {user}")     # call_tool turns this into {"error": ...}
    return {"status": "disabled", "user": user, "reason": reason}

@tool(description="Isolate a host from the network to stop an attack spreading. DESTRUCTIVE: requires human approval. Give a clear reason.", destructive=True)
def isolate_host(hostname: str, reason: str)  -> dict:
    if hostname not in HOSTS:
        raise ValueError(f"unknown hostname: {hostname}")     # call_tool turns this into {"error": ...}
    return {"status": "isolated", "hostname": hostname, "reason": reason}

CHANGE_TICKETS = json.loads((MOCK / "change_tickets.json").read_text())

@tool(description="Look up an IT change ticket by id (e.g. CHG-2026-1150) to verify claimed maintenance.")
def lookup_change_ticket(ticket_id: str) -> dict:
    if ticket_id not in CHANGE_TICKETS:
        raise ValueError(f"change ticket not found: {ticket_id}")     # call_tool turns this into {"error": ...}
    return CHANGE_TICKETS[ticket_id]
    
if __name__ == "__main__":
    print(call_tool("lookup_ip_reputation", {"ip": "185.220.101.47"}))
    print(call_tool("get_host_info", {"hostname": "nope"}))      # should be {"error": ...}
    print(call_tool("format_disk", {}))
    print(call_tool("search_logs", {"user": "j.adel"}))
    print(call_tool("disable_user_account", {"user": "j.adel", "reason": "test"}))   # should succeed
    print(call_tool("isolate_host", {"hostname": "nope", "reason": "test"}))  
    print(call_tool("get_user_login_history", {"user": "j.adel"}))                     # should be a list
    print(call_tool("isolate_host", {"hostname": "FIN-WS-022", "reason": "test"}))     # should succeed# should be an error
    print(build_schema(REGISTRY["search_logs"]["fn"]))