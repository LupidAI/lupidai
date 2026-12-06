Gem::Specification.new do |s|
  s.name        = "agentum-sdk"
  s.version     = "0.1.0"
  s.summary     = "Ruby SDK for the Agentum Agentic IAM platform"
  s.description = "Thin HTTP client + framework mixins for LangChain.rb and OpenAI Ruby"
  s.authors     = ["Agentum"]
  s.license     = "Apache-2.0"
  s.homepage    = "https://github.com/agentum/agentum-ruby"
  s.required_ruby_version = ">= 2.7"

  s.files       = Dir["lib/**/*.rb"]
  s.require_paths = ["lib"]

  # No runtime dependencies — uses Ruby stdlib only (net/http, json, uri)
  s.add_development_dependency "minitest",  "~> 5.20"
  s.add_development_dependency "webmock",   "~> 3.23"
end
