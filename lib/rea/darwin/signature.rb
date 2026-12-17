module Rea
  module Darwin
    class Signature
      CATEGORIES = {
        "audio" => "audio", "communication" => "communication", "driving-task" => "driving-task",
        "charging" => "ev-charging", "fueling" => "fueling", "maps" => "navigation", "parking" => "parking",
        "public-safety" => "public-safety", "quick-ordering" => "quick-food-ordering", "video" => "video",
        "voice-based-conversation" => "voice-based-conversation", "messaging" => "communication",
        "calling" => "communication", "playable-content" => "audio"
      }.freeze

      def initialize(reader, image)
        @reader = reader
        @image = image
      end

      def read
        names = @image.slices.map { |slice| slice["name"] }
        selected = @image.selected["name"] if @image.universal?
        detail = display(selected, "--verbose=4").last
        requirement = display(selected, "-r-").join("\n").force_encoding("UTF-8").scrub
        raw = display(selected, "--entitlements", ":-").first
        signed = !detail.include?("not signed at all")
        fields = {}
        detail.lines(chomp: true).each do |line|
          key, split, value = line.partition("=")
          fields[key] = value unless split.empty?
        end
        entitlements = Plist.new(raw).parse["value"] unless raw.empty?
        format = fields["Format"]
        described = selected || format&.match(/thin \(([^)]+)\)/)&.[](1)
        checked = names.size > 1 ? names : []
        unsigned = checked.select { |name| display(name, "--verbose=4").last.include?("not signed at all") }
        limitations = []
        limitations << "Artifact is not signed." unless signed
        limitations << "Inspected a digest-verified Mach-O byte snapshot; filesystem-bound signing context and trust validation are not examined."
        if names.size > 1
          limitations << "Partial signature coverage: signature identity, hashes, designated requirement, entitlements and runtime state describe the requested #{selected} architecture; other slices' metadata is not returned."
          limitations << "Unsigned Mach-O slices: #{unsigned.join(', ')}." if unsigned.any?
        end
        {
          "signed" => signed, "identifier" => fields["Identifier"], "format" => format,
          "team_identifier" => fields["TeamIdentifier"] == "not set" ? nil : fields["TeamIdentifier"],
          "cdhashes" => detail.scan(/^(?:CandidateCDHash \w+|CDHash)=(\h+)$/).flatten.uniq,
          "hash_algorithms" => fields["Hash choices"].to_s.split(/[, ]+/),
          "authorities" => detail.scan(/^Authority=(.+)$/).flatten,
          "designated_requirement" => requirement[/^(?:# )?designated => (.+)$/, 1],
          "entitlements" => entitlements, "carplay" => carplay(entitlements), "timestamp" => fields["Timestamp"],
          "hardened_runtime" => signed ? detail.match?(/^CodeDirectory .*flags=.*\bruntime\b/) : nil,
          "slices" => { "described" => described, "architectures" => signed && !selected ? [] : names,
            "unmapped" => false, "checked" => checked, "unsigned" => unsigned },
          "provenance" => @reader.provenance, "limitations" => limitations
        }
      end

      private

      def display(architecture, *options)
        @reader.run("codesign", "-d", *(architecture ? ["-a", architecture] : []), *options)
      end

      def carplay(entitlements)
        unless entitlements.is_a?(Hash)
          return { "status" => "unknown", "entitlements" => [], "categories" => [], "video_supported" => nil }
        end
        entries = CATEGORIES.filter_map do |suffix, category|
          name = suffix == "playable-content" ? "com.apple.developer.playable-content" : "com.apple.developer.carplay-#{suffix}"
          next unless entitlements.key?(name)
          value = entitlements[name]
          { "entitlement" => name, "category" => category, "deprecated" => %w[messaging calling playable-content].include?(suffix),
            "enabled" => [true, false].include?(value) ? value : nil }
        end
        categories = entries.filter_map { |entry| entry["category"] if entry["enabled"] }.uniq.sort
        video = entries.find { |entry| entry["category"] == "video" }
        { "status" => "observed", "entitlements" => entries, "categories" => categories,
          "video_supported" => video ? video["enabled"] : false }
      end
    end
  end
end
