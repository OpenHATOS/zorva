#!/usr/bin/env ruby
# Check that the telemetry store does not publish a host port.
require 'yaml'
require 'open3'
require 'json'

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

chart = 'server/deploy/helm/zorva'
options = %w[--set image=example/server --set serverSecret=server --set tlsSecret=tls --set telemetry.existingSecret=telemetry]
_lint, lint_error, lint_status = Open3.capture3('helm', 'lint', chart, *options)
abort "Helm lint failed: #{lint_error}" unless lint_status.success?
rendered, error, status = Open3.capture3('helm', 'template', 'test', chart, *options)
abort "Helm template failed: #{error}" unless status.success?
resources = YAML.safe_load_stream(rendered).compact
store_service = resources.find { |item| item['kind'] == 'Service' && item.dig('metadata', 'name') == 'test-openobserve' }
abort 'OpenObserve Helm Service must be ClusterIP' unless store_service&.dig('spec', 'type') == 'ClusterIP'
store = resources.find { |item| item['kind'] == 'StatefulSet' && item.dig('metadata', 'name') == 'test-openobserve' }
server = resources.find { |item| item['kind'] == 'Deployment' && item.dig('metadata', 'name') == 'test-server' }
claim = resources.find { |item| item['kind'] == 'PersistentVolumeClaim' && item.dig('metadata', 'name') == 'test-openobserve-data' }
abort 'OpenObserve data claim must survive chart removal' unless claim&.dig('metadata', 'annotations', 'helm.sh/resource-policy') == 'keep'
abort 'OpenObserve must use its persistent data claim' unless store&.dig('spec', 'template', 'spec', 'volumes')&.any? { |volume| volume.dig('persistentVolumeClaim', 'claimName') == 'test-openobserve-data' }
store_env = store&.dig('spec', 'template', 'spec', 'containers', 0, 'env') || []
server_env = server&.dig('spec', 'template', 'spec', 'containers', 0, 'env') || []
secret_reference = { 'name' => 'telemetry', 'key' => 'ZORVA_O2_PASSWORD' }
store_password = store_env.find { |entry| entry['name'] == 'ZO_ROOT_USER_PASSWORD' }
server_password = server_env.find { |entry| entry['name'] == 'ZORVA_O2_PASSWORD' }
abort 'Server and store must use the same telemetry password Secret' unless store_password&.dig('valueFrom', 'secretKeyRef') == secret_reference && server_password&.dig('valueFrom', 'secretKeyRef') == secret_reference
abort 'Server must use the private store Service' unless server_env.any? { |entry| entry['name'] == 'ZORVA_O2_URL' && entry['value'] == 'http://test-openobserve:5080' }
abort 'OpenObserve must not have an Ingress' if resources.any? { |item| item['kind'] == 'Ingress' && JSON.generate(item).include?('test-openobserve') }
policy = resources.find { |item| item['kind'] == 'NetworkPolicy' && item.dig('metadata', 'name') == 'test-openobserve' }
expected_target = { 'app.kubernetes.io/instance' => 'test', 'app.kubernetes.io/component' => 'openobserve' }
abort 'OpenObserve policy must select only its store pods' unless policy&.dig('spec', 'podSelector', 'matchLabels') == expected_target && policy.dig('spec', 'policyTypes') == ['Ingress']
expected_peer = { 'podSelector' => { 'matchLabels' => { 'app.kubernetes.io/instance' => 'test', 'app.kubernetes.io/component' => 'server' } } }
abort 'OpenObserve ingress must allow only the release server pods' unless policy&.dig('spec', 'ingress') == [{ 'from' => [expected_peer], 'ports' => [{ 'protocol' => 'TCP', 'port' => 5080 }] }]
disabled, error, status = Open3.capture3('helm', 'template', 'test', chart, *options, '--set', 'telemetry.enabled=false')
abort "Helm template with telemetry disabled failed: #{error}" unless status.success?
disabled_resources = YAML.safe_load_stream(disabled).compact
abort 'Disabled telemetry must not deploy OpenObserve resources' if disabled_resources.any? { |item| %w[test-openobserve test-openobserve-data].include?(item.dig('metadata', 'name')) }
disabled_server = disabled_resources.find { |item| item['kind'] == 'Deployment' && item.dig('metadata', 'name') == 'test-server' }
abort 'Disabled telemetry must not configure the store URL' if disabled_server.dig('spec', 'template', 'spec', 'containers', 0, 'env').any? { |entry| entry['name'] == 'ZORVA_O2_URL' }
_missing, _error, missing_status = Open3.capture3('helm', 'template', 'test', chart, *options, '--set', 'telemetry.existingSecret=')
abort 'Enabled telemetry must require a password Secret' if missing_status.success?
long_release = 'a' * 53
long_rendered, error, status = Open3.capture3('helm', 'template', long_release, chart, *options)
abort "Helm template with a long release name failed: #{error}" unless status.success?
long_resources = YAML.safe_load_stream(long_rendered).compact
long_store = long_resources.find { |item| item['kind'] == 'StatefulSet' }
store_name = long_store&.dig('metadata', 'name')
abort 'OpenObserve pod name must fit in 63 characters' unless store_name && "#{store_name}-0".length <= 63 && long_store.dig('spec', 'serviceName') == store_name
abort 'OpenObserve Service name must match its StatefulSet' unless long_resources.any? { |item| item['kind'] == 'Service' && item.dig('metadata', 'name') == store_name }
other_release = ('a' * 52) + 'b'
other_rendered, error, status = Open3.capture3('helm', 'template', other_release, chart, *options)
abort "Helm template with a second long release name failed: #{error}" unless status.success?
other_store = YAML.safe_load_stream(other_rendered).compact.find { |item| item['kind'] == 'StatefulSet' }
abort 'Long release names must not share an OpenObserve store name' if other_store&.dig('metadata', 'name') == store_name
_invalid, _error, invalid_status = Open3.capture3('helm', 'template', 'test', chart, *options, '--set', 'telemetry.retentionDays=2')
abort 'Helm must reject retention values that the server cannot use' if invalid_status.success?
_invalid, _error, zero_status = Open3.capture3('helm', 'template', 'test', chart, *options, '--set', 'telemetry.retentionDays=0')
abort 'Helm must reject a zero retention period for OpenObserve' if zero_status.success?
puts 'OpenObserve has no published host port.'
