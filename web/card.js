(function () {
  "use strict";
  var WIDTH = 860, HEIGHT = 594, NS = "http://www.w3.org/2000/svg";

  function node(name, attrs) {
    var element = document.createElementNS(NS, name);
    Object.keys(attrs).forEach(function (key) {
      if (attrs[key] !== null && attrs[key] !== undefined) { element.setAttribute(key, attrs[key]); }
    });
    return element;
  }

  function draw(world, data) {
    var svg = document.getElementById("map");
    svg.setAttribute("viewBox", "0 0 " + WIDTH + " " + HEIGHT);
    var projection = d3.geoNaturalEarth1().fitSize([WIDTH, HEIGHT], { type: "Sphere" });
    var path = d3.geoPath(projection);

    svg.appendChild(node("path", { class: "sphere", d: path({ type: "Sphere" }) }));

    var hit = {};
    var top = 1;
    (data.countries || []).forEach(function (country) {
      if (!country.id) { return; }
      var events = country.events != null ? country.events : country.attacks;
      hit[String(Number(country.id))] = events;
      top = Math.max(top, events || 0);
    });
    var span = Math.log1p(top) || 1;

    var countries = topojson.feature(world, world.objects.countries);
    countries.features.forEach(function (feature) {
      var events = hit[String(Number(feature.id))];
      var shade = null;
      if (events) {
        // The same log ramp and the same two colours as the page.
        var k = Math.min(1, Math.log1p(events) / span);
        shade = "rgb(" + Math.round(27 + (122 - 27) * k) + "," +
                         Math.round(36 + (90 - 36) * k) + "," +
                         Math.round(51 + (44 - 51) * k) + ")";
      }
      svg.appendChild(node("path", { class: "land", d: path(feature), fill: shade }));
    });

    var sensor = data.sensor_location;
    var origins = (data.origins || []).slice(0, 40);
    if (!sensor) { return; }
    var home = [sensor.lon, sensor.lat];

    origins.forEach(function (origin) {
      var along = d3.geoInterpolate([origin.lon, origin.lat], home);
      var points = [];
      for (var i = 0; i <= 36; i += 1) { points.push(along(i / 36)); }
      var d = path({ type: "LineString", coordinates: points });
      if (!d) { return; }
      svg.appendChild(node("path", {
        class: "arc", d: d, "stroke-width": 1.5, "stroke-opacity": 0.72
      }));
    });

    origins.forEach(function (origin) {
      var xy = projection([origin.lon, origin.lat]);
      if (xy) { svg.appendChild(node("circle", { class: "origin", cx: xy[0], cy: xy[1], r: 4.2 })); }
    });

    var at = projection(home);
    if (!at) { return; }
    var x = at[0], y = at[1];
    svg.appendChild(node("circle", { class: "home-glow", cx: x, cy: y, r: 17 }));
    svg.appendChild(node("circle", { class: "home-ring", cx: x, cy: y, r: 10 }));
    svg.appendChild(node("path", {
      class: "home-icon",
      d: "M" + (x - 5.4) + "," + (y + 0.5) + "L" + x + "," + (y - 5) + "L" + (x + 5.4) + "," + (y + 0.5) +
         "L" + (x + 3.7) + "," + (y + 0.5) + "L" + (x + 3.7) + "," + (y + 5) +
         "L" + (x + 1.3) + "," + (y + 5) + "L" + (x + 1.3) + "," + (y + 1.4) +
         "L" + (x - 1.3) + "," + (y + 1.4) + "L" + (x - 1.3) + "," + (y + 5) +
         "L" + (x - 3.7) + "," + (y + 5) + "L" + (x - 3.7) + "," + (y + 0.5) + "Z"
    }));
  }

  Promise.all([
    fetch("data/world-110m.json").then(function (r) { return r.json(); }),
    fetch("data/live.json").then(function (r) { return r.json(); })
  ]).then(function (both) {
    draw(both[0], both[1]);
    document.documentElement.dataset.ready = "1";
  });
})();
