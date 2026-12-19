// Refusing the example persona.
//
// config/arapuca.collection.example.yaml is a template, and every
// identity value in it is published: the persona block, and the
// sensor name, hostnames, banners and device address around it. A
// collection sensor that ships with any of them unchanged shares its
// face with every other copy of the file, which is the fingerprint
// the per-sensor persona exists to avoid. Nothing stopped that
// before: the template loaded and ran as-is, and the guard that
// followed covered only the persona block, so a sensor that generated
// its decoys and kept the template's hostname still shipped the
// template's face.
//
// The showcase sensor is unaffected. Its identity is the defaults in
// PersonaConfig, a different set of values, published on purpose.
// This guard names only the template's values, so the showcase, a
// bare checkout and the shipped configuration all still start, and a
// collection sensor is refused until it generates its own.
#pragma once

#include <arapuca/core/config.hpp>

#include <string_view>

namespace arapuca::core {

/// The first identity field still holding its example value from the
/// collection template, named as in the file ("persona.<field>",
/// "ssh.hostname", "sensor_name", ...), or empty when the identity
/// is the sensor's own. Comparison ignores case: a MAC address in
/// the other case is the same address, and a case variant of a
/// published decoy secret is still the published decoy.
[[nodiscard]] std::string_view example_persona_field(const Config& config);

}  // namespace arapuca::core
