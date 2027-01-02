package ztx.authz_test

import data.ztx.authz
import rego.v1

grant := {"allow": true, "reason": "granted by role permission"}

deny := {"allow": false, "reason": "no rule grants this action (deny by default)"}

untrusted := {"allow": false, "reason": "untrusted device"}

outside := {"allow": false, "reason": "outside access window"}

alice := ["service_a_user"]

bob := ["service_b_user"]

carol := ["service_a_user", "service_b_user", "service_a_writer"]

request(user, roles, resource, action) := {
	"subject": {"user": user, "roles": roles},
	"resource": resource,
	"action": action,
	"context": {"device_trusted": true, "hour": 10},
}

base := request("alice", alice, "service-a", "read")

# Replace nested objects so missing fields stay missing.
replace_field(key, value) := object.union(object.remove(base, [key]), {key: value})

context_request(trusted, hour) := replace_field("context", {"device_trusted": trusted, "hour": hour})

bounds(start, end) := {"start_hour": start, "end_hour": end}

decide(req) := result if {
	result := authz.decision with input as req
}

# Columns: A read, A write, B read, B write.
test_permission_matrix_sixteen_combinations if {
	operations := [["service-a", "read"], ["service-a", "write"], ["service-b", "read"], ["service-b", "write"]]
	users := [
		["alice", alice, [grant, deny, deny, deny]],
		["bob", bob, [deny, deny, grant, deny]],
		["carol", carol, [grant, grant, grant, deny]],
		["dave", [], [deny, deny, deny, deny]],
	]
	count(users) * count(operations) == 16
	every row in users {
		[user, roles, expected] := row
		every i, op in operations {
			decide(request(user, roles, op[0], op[1])) == expected[i]
		}
	}
}

test_role_isolation_matrix if {
	writer := ["service_a_writer"]
	readers := ["service_a_user", "service_b_user"]
	duplicate := ["service_a_user", "service_a_user"]
	cases := [
		["carol", writer, "service-a", "read", grant],
		["carol", writer, "service-a", "write", grant],
		["carol", writer, "service-b", "read", deny],
		["carol", writer, "service-b", "write", deny],
		["alice", alice, "service-a", "write", deny],
		["bob", bob, "service-b", "write", deny],
		["reader", readers, "service-a", "read", grant],
		["reader", readers, "service-b", "read", grant],
		["reader", readers, "service-a", "write", deny],
		["reader", readers, "service-b", "write", deny],
		["viewer", ["viewer"], "service-a", "read", deny],
		["alice", ["viewer", "service_a_user"], "service-a", "read", grant],
		["dave", [], "service-a", "read", deny],
		["alice", duplicate, "service-a", "read", grant],
		["alice", duplicate, "service-a", "write", deny],
		["carol", ["service_b_user", "service_a_writer", "service_a_user"], "service-a", "write", grant],
		["carol", ["service_a_user", "service_a_writer", "service_b_user"], "service-a", "write", grant],
		["alice", ["Service_A_User"], "service-a", "read", deny],
		["alice", ["SERVICE_A_USER"], "service-a", "read", deny],
		["alice", [" service_a_user"], "service-a", "read", deny],
		["alice", ["service_a_user "], "service-a", "read", deny],
		["dave", ["default-roles-ztx"], "service-a", "read", deny],
		["dave", ["offline_access"], "service-a", "read", deny],
		["dave", ["admin"], "service-a", "read", deny],
		["dave", ["uma_authorization"], "service-b", "write", deny],
	]
	count(cases) == 25
	every row in cases {
		[user, roles, resource, action, expected] := row
		decide(request(user, roles, resource, action)) == expected
	}
}

test_authorization_depends_on_roles_not_usernames if {
	decide(request("alice", [], "service-a", "read")) == deny
	every user in ["zoe", "mallory", "bob"] {
		decide(request(user, alice, "service-a", "read")) == grant
	}
}

test_boolean_true_device_trust_grants if decide(base) == grant

test_non_boolean_device_trust_is_untrusted if {
	values := [false, null, "true", "false", "TRUE", 1, 0, "", [], ["true"], {}, {"trusted": true}]
	count(values) == 12
	every v in values {
		decide(context_request(v, 10)) == untrusted
	}
}

test_missing_device_trust_field_is_untrusted if {
	decide(replace_field("context", {"hour": 10})) == untrusted
}

test_malformed_context_is_untrusted if {
	decide(object.remove(base, ["context"])) == untrusted
	decide({}) == untrusted
	every ctx in [null, "trusted", ["trusted"], 10, true] {
		decide(replace_field("context", ctx)) == untrusted
	}
}

test_absent_input_document_is_untrusted if authz.decision == untrusted

test_access_window_boundaries if {
	every h in [8, 9, 10, 18, 19] {
		decide(context_request(true, h)) == grant
	}
	every h in [0, 7, 20, 21, 23] {
		decide(context_request(true, h)) == outside
	}
}

test_invalid_hour_values_fail_closed if {
	hours := [-1, 24, 25, 100, 8.5, 19.9, "8", "10", null, true, false, [], {}]
	count(hours) == 13
	every h in hours {
		decide(context_request(true, h)) == outside
	}
}

test_missing_hour_field_fails_closed if {
	decide(replace_field("context", {"device_trusted": true})) == outside
}

test_integral_float_hour_is_accepted if decide(context_request(true, 10.0)) == grant

test_production_access_window_bounds if {
	data.ztx.config.access_window == bounds(8, 20)
	decide(context_request(true, 8)) == grant
	decide(context_request(true, 20)) == outside
}

test_configurable_window_bounds if {
	cases := [
		[6, 18, 6, grant], [6, 18, 18, outside],
		[10, 15, 9, outside], [10, 15, 10, grant],
		[10, 15, 14, grant], [10, 15, 15, outside],
		[0, 24, 0, grant], [0, 24, 23, grant],
	]
	count(cases) == 8
	every row in cases {
		[start, end, hour, expected] := row
		decide(context_request(true, hour)) == expected with data.ztx.config.access_window as bounds(start, end)
	}
}

test_invalid_window_configuration_fails_closed if {
	windows := [
		null, {}, "08:00-20:00", [],
		bounds(-1, 20), bounds(8, 25), bounds(24, 25),
		bounds(8, 8), bounds(20, 8), bounds(8.5, 20), bounds(8, 20.5),
		bounds("8", 20), bounds(8, "20"), bounds(true, 20), bounds(8, false),
		{"end_hour": 20}, {"start_hour": 8},
	]
	count(windows) == 17
	every window in windows {
		decide(base) == outside with data.ztx.config.access_window as window
	}
}

test_missing_access_window_fails_closed if {
	decide(base) == outside with data.ztx.config as {}
}

test_malformed_subjects_never_grant if {
	decide(object.remove(base, ["subject"])) == deny
	every subject in [null, "alice", ["alice"], {"roles": alice}] {
		decide(replace_field("subject", subject)) == deny
	}
	every user in ["", null, 42, true] {
		decide(request(user, alice, "service-a", "read")) == deny
	}
}

test_malformed_roles_never_grant if {
	decide(replace_field("subject", {"user": "alice"})) == deny
	invalid := [
		null, "service_a_user", 42, {"role": "service_a_user"}, true,
		[42], [null], [{"role": "service_a_user"}], [alice], [true],
		["service_a_user", 42], [42, "service_a_user"],
	]
	count(invalid) == 12
	every roles in invalid {
		decide(request("alice", roles, "service-a", "read")) == deny
	}
}

test_invalid_resources_never_grant if {
	values := ["service-c", "SERVICE-A", "Service-A", "a", "/service-a", "service-a/", "", null, 42, ["service-a"], {"name": "service-a"}]
	count(values) == 11
	every v in values {
		decide(replace_field("resource", v)) == deny
	}
}

test_invalid_actions_never_grant if {
	values := ["READ", "WRITE", "GET", "POST", "delete", "admin", "", null, 42, ["read"], {"name": "read"}]
	count(values) == 11
	every v in values {
		decide(replace_field("action", v)) == deny
	}
}

test_missing_resource_or_action_never_grants if {
	every key in ["resource", "action"] {
		decide(object.remove(base, [key])) == deny
	}
}

test_denial_reason_precedence if {
	dave := request("dave", [], "service-a", "read")
	decide(object.union(dave, {"context": {"device_trusted": false, "hour": 23}})) == untrusted
	decide(context_request(false, 10)) == untrusted
	decide(object.union(dave, {"context": {"hour": 23}})) == outside
	decide(dave) == deny
	decide(context_request(true, 24)) == outside
	decide(replace_field("context", {})) == untrusted
	decide(base) == grant
}

test_untrusted_device_precedes_invalid_window_configuration if {
	decide(context_request(false, 10)) == untrusted with data.ztx.config.access_window as bounds(20, 8)
}

contract_inputs := [
	base, context_request(false, 10), context_request(true, 23),
	request("dave", [], "service-a", "read"), {},
	request("alice", ["service_a_user", 42], "service-a", "read"),
]

test_decision_shape_is_exactly_allow_and_reason if {
	count(contract_inputs) == 6
	every item in contract_inputs {
		result := decide(item)
		is_object(result)
		object.keys(result) == {"allow", "reason"}
		is_boolean(result.allow)
		is_string(result.reason)
	}
}

test_every_decision_matches_an_accepted_object if {
	every item in contract_inputs {
		decide(item) in {grant, deny, untrusted, outside}
	}
}
