// The open ports of a host as the pages count them: services. An address that accepts connections on every port keeps the ports that were asked and
// said nothing as one line (cveFeed.port_flood).

// How many services a host has, over its addresses.
export const serviceCount = (h) => ((h && h.ips) || []).reduce((n, ip) => n + (ip.ports || []).length, 0);

// The line for the ports of one address that are not services, or "" when it has none.
export const unprovenLine = (ip) =>
  ip && ip.unproven_ports && ip.ports_note ? `${ip.ports_note} ${Number(ip.open_ports_total).toLocaleString("en-US")} ports accept a connection in all.` : "";
