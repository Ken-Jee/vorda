# Differential oracle for Vorda's RubyGems ordering: every version text in the OSV RubyGems
# export (affected[].versions and range events), sorted by Ruby's own Gem::Version.
# Also 20,000 seeded random texts.
# Usage: ruby gem-order.rb EXPORT_DIR OUT_FILE
# OUT_FILE lines: "R\t<text>" for texts Gem::Version rejects, then "G\t<text>\t<text>..." one line
# per group of equal versions, in ascending order.
require "json"

dir, out = ARGV
texts = {}
Dir.glob(File.join(dir, "*.json")).each do |f|
  rec = JSON.parse(File.read(f, encoding: "UTF-8"))
  (rec["affected"] || []).each do |a|
    next unless a.dig("package", "ecosystem") == "RubyGems"
    (a["versions"] || []).each { |v| texts[v] = true if v.is_a?(String) }
    (a["ranges"] || []).each do |r|
      (r["events"] || []).each do |e|
        e.each_value { |v| texts[v] = true if v.is_a?(String) && !%w[0 *].include?(v) }
      end
    end
  end
end
# Plus seeded random texts, so rejected forms and odd orderings are covered too.
rng = Random.new(20261127)
alphabet = %w[0 1 2 9 0 1 . . . - a b z A Z pre rc _ + \s]
20_000.times { texts[Array.new(rng.rand(1..8)) { alphabet.sample(random: rng) }.join.gsub("\\s", " ")] = true }
good, bad = texts.keys.partition { |t| !t.strip.empty? && Gem::Version.correct?(t) }
groups = good.group_by { |t| Gem::Version.new(t).canonical_segments }.sort_by { |_, ts| Gem::Version.new(ts.first) }
File.open(out, "w") do |io|
  bad.sort.each { |t| io.puts "R\t#{t}" }
  groups.each { |_, ts| io.puts(["G", *ts.sort].join("\t")) }
end
warn "#{good.size} good in #{groups.size} groups, #{bad.size} rejected"
