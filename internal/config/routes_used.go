package config

import "reflect"

// RoutesUsed are the routes an instance can send mail on by its configuration. Maps
// and settings that only another instance's routes need are not asked of it
// (ARCHITECTURE "Global routes and per-instance defaults"). Every value of the
// instance that is the name of a route counts, so the result errs towards too many;
// a grant without values may name any route.
func RoutesUsed(c Config, in Instance) map[string]bool {
	used := map[string]bool{DirectMX: true}

	add := func(name string) {
		if _, ok := c.Routes[name]; ok {
			used[name] = true
		}
	}

	eachString(reflect.ValueOf(in), add)

	// The defaults the instance has none of its own for.
	own, global := reflect.ValueOf(in.RoutingDefaults), reflect.ValueOf(c.RoutingDefaults)
	for i := range own.NumField() {
		if own.Field(i).String() == "" {
			add(global.Field(i).String())
		}
	}

	for _, r := range in.HookRegistrations {
		for _, s := range r.Subscriptions {
			for _, g := range s.Grants {
				if len(g.Values) == 0 && g.Path == "/envelope/to/*/route/name" {
					for name := range c.Routes {
						add(name)
					}
				}
			}
		}
	}

	for name := range used {
		add(string(c.Routes[name].SRSMail.UnmarkedRoute))
	}

	return used
}

// eachString calls f for every exported string below v, map keys left out.
func eachString(v reflect.Value, f func(string)) {
	switch v.Kind() {
	case reflect.String:
		f(v.String())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				eachString(v.Field(i), f)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			eachString(v.Index(i), f)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			eachString(it.Value(), f)
		}
	}
}
