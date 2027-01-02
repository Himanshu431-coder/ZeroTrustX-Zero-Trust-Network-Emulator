package ztx.authz

import rego.v1

permissions := {
	"service_a_user": {"service-a": {"read"}},
	"service_b_user": {"service-b": {"read"}},
	"service_a_writer": {"service-a": {"read", "write"}},
}

default allow := false

allow if {
	device_ok
	window_ok
	role_ok
}

device_ok if input.context.device_trusted == true

whole_number(n) if {
	is_number(n)
	n == floor(n)
}

window_ok if {
	window := data.ztx.config.access_window
	start := window.start_hour
	end := window.end_hour
	hour := input.context.hour

	whole_number(start)
	whole_number(end)
	whole_number(hour)

	0 <= start
	start < end
	end <= 24
	start <= hour
	hour < end
}

role_ok if {
	is_object(input)
	is_object(input.context)
	is_object(input.subject)
	is_string(input.subject.user)
	input.subject.user != ""

	roles := input.subject.roles
	is_array(roles)

	every role in roles {
		is_string(role)
	}

	input.resource in {"service-a", "service-b"}
	input.action in {"read", "write"}

	some role in roles
	input.action in permissions[role][input.resource]
}

reason := "granted by role permission" if allow

else := "untrusted device" if not device_ok

else := "outside access window" if not window_ok

else := "no rule grants this action (deny by default)"

decision := {
	"allow": allow,
	"reason": reason,
}
