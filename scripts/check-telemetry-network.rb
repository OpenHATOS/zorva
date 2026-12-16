#!/usr/bin/env ruby
# Check that the telemetry store does not publish a host port.
require 'yaml'

compose = YAML.safe_load_file('server/deploy/compose/compose.yaml')
store = compose.fetch('services').fetch('openobserve')
abort 'OpenObserve must not publish ports or use network_mode' if store.key?('ports') || store.key?('network_mode')
abort 'OpenObserve must use the exec-form health probe' unless store.dig('healthcheck', 'test') == ['CMD', '/openobserve-health']
quadlet = File.read('server/deploy/quadlet/zorva-openobserve.container')
networks = quadlet.scan(/^\s*Network\s*=\s*([^\s#]+)\s*$/i).flatten
if quadlet.match?(/^\s*(PublishPort|PodmanArgs)\s*=/i) || networks != ['zorva.network']
  abort 'OpenObserve Quadlet must use only zorva.network and must not publish ports or use PodmanArgs'
end
abort 'OpenObserve Quadlet must use the exec-form health probe' unless quadlet.match?(/^\s*HealthCmd\s*=\s*\["CMD",\s*"\/openobserve-health"\]\s*$/)
puts 'OpenObserve has no published host port.'
