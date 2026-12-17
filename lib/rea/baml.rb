# frozen_string_literal: true

module Rea
  # BAML is a sequence of little-endian records. Type and converter names
  # are data only. The reader never resolves a CLR class or opens a resource.
  class Baml
    NAMES = %w[inspect_baml].freeze
    PROVIDER = { "id" => "rea-baml", "name" => "REA WPF BAML reader", "version" => "1" }.freeze
    LIMITS = {
      "max_file_bytes" => [16 << 20, 28..(64 << 20)], "max_records" => [262_144, 1..4_194_304],
      "max_elements" => [16_384, 1..262_144], "max_text_bytes" => [64 << 20, 1..(256 << 20)]
    }.freeze
    HEADER = ([12].pack("V") + "MSBAML".encode("UTF-16LE").b).freeze
    RECORDS = %w[
      Unknown DocumentStart DocumentEnd ElementStart ElementEnd Property PropertyCustom PropertyComplexStart
      PropertyComplexEnd PropertyArrayStart PropertyArrayEnd PropertyIListStart PropertyIListEnd PropertyIDictionaryStart
      PropertyIDictionaryEnd LiteralContent Text TextWithConverter RoutedEvent ClrEvent XmlnsProperty XmlAttribute
      ProcessingInstruction Comment DefTag DefAttribute EndAttributes PIMapping AssemblyInfo TypeInfo TypeSerializerInfo
      AttributeInfo StringInfo PropertyStringReference PropertyTypeReference PropertyWithExtension PropertyWithConverter
      DeferableContentStart DefAttributeKeyString DefAttributeKeyType KeyElementStart KeyElementEnd ConstructorParametersStart
      ConstructorParametersEnd ConstructorParameterType ConnectionId ContentProperty NamedElementStart StaticResourceStart
      StaticResourceEnd StaticResourceId TextWithId PresentationOptionsAttribute LineNumberAndPosition LinePosition
      OptimizedStaticResource PropertyWithStaticResourceId
    ].freeze
    # A nil width uses a 7-bit length including the length prefix itself.
    WIDTH = [
      nil, 6, 0, 3, 0, nil, nil, 2, 0, 2, 0, 2, 0, 2, 0,
      nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, 0, nil, nil, nil, nil, nil, nil,
      4, 4, 6, nil, 4, nil, 9, 9, 0, 0, 0, 2, 4, 2, 3, 3, 0, 2, nil, nil, 8, 4, 3, 4
    ].freeze

    def self.call(name, args)
      new(args).report(name)
    end

    def initialize(args)
      @caller = args["path"]
      @params = LIMITS.to_h do |key, (default, range)|
        value = args.fetch(key, default)
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && range.cover?(value)
        [key, value]
      end
      @path = @params["path"] = Rea.path(@caller)
      @bytes = Rea.read(@path, limit: @params["max_file_bytes"])
      raise Error, "Expected a complete MSBAML header." unless @bytes.start_with?(HEADER) && @bytes.size >= 28
      @position, @limit = 28, @bytes.size
      @remaining = @params["max_text_bytes"]
      @working_bytes = 128 << 20
      @assemblies, @types, @attributes, @strings = {}, {}, {}, { -1 => "Name", -2 => "Uid" }
      @namespaces, @mappings, @elements, @bindings, @references = [], [], [], [], []
      @counts, @unresolved = Hash.new(0), {}
      @stack, @sections = [], []
      @records = @unbalanced = @undecoded = 0
    end

    def report(name)
      reader, updater, writer = @bytes.unpack("@16v6").each_slice(2).map { |pair| pair.join(".") }
      raise Error, "Unsupported BAML reader version." unless reader == "0.96"
      read_records
      assemblies = @assemblies.map do |id, value|
        charge(value)
        { "id" => id, "name" => value }
      end
      types = @types.map do |id, (value, owner)|
        charge(value, @assemblies[owner])
        { "id" => id, "name" => value, "assembly" => @assemblies[owner] }
      end
      root = @elements.first&.fetch("type")
      @class_name ||= root if types.any? { |row| row["name"] == root }
      sha = Digest::SHA256.hexdigest(@bytes)
      limits, status = coverage
      result = {
        "artifact" => { "path" => @path, "sha256" => sha, "bytes" => @bytes.size },
        "format" => { "feature" => "MSBAML", "reader_version" => reader, "updater_version" => updater, "writer_version" => writer },
        "known_types_source" => "dotnet/wpf bddc4298", "class_name" => @class_name, "assemblies" => assemblies, "types" => types,
        "xml_namespaces" => @namespaces, "clr_mappings" => @mappings, "elements" => @elements, "bindings" => @bindings,
        "resource_references" => @references, "record_counts" => @counts,
        "coverage" => { "status" => status, "records" => @records, "elements" => @elements.size }, "limitations" => limits
      }
      locations = [{ "kind" => "artifact-path", "path" => @path }, { "kind" => "file-offset-range", "start" => 0, "end" => 28 },
        { "kind" => "file-offset-range", "start" => 28, "end" => @bytes.size }]
      Evidence.create(Evidence.subject(@path, sha, "file"), name, result, provider: PROVIDER, parameters: @params,
        confidence: "observed", locations: locations, limitations: limits, caller_input_path: @caller)
    end

    private

    def charge(*values)
      values.each { |value| @remaining -= value.bytesize if value }
      raise Error, "BAML exceeds max_text_bytes." if @remaining.negative?
    end

    # A key may expand a declared type repeatedly before any value element
    # consumes it. Limit that work even for keys missing from the final report.
    def reserve(size)
      raise Error, "BAML exceeds the metadata budget." if (@working_bytes -= size).negative?
    end

    def take(size)
      offset = @position
      @position += size
      raise Error, "Truncated BAML record." if @position > @limit
      offset
    end

    def byte = @bytes.getbyte(take(1))
    def short = @bytes.unpack1("s<", offset: take(2))
    def int = @bytes.unpack1("l<", offset: take(4))

    def length
      value = 0
      5.times do |i|
        part = byte
        value |= (part & 127) << (7 * i)
        return value if part < 128 && value <= 0x7fffffff
      end
      raise Error, "Invalid BAML length."
    end

    def string
      size = length
      value = @bytes.byteslice(take(size), size).force_encoding("UTF-8")
      raise Error, "Invalid UTF-8 in BAML record." unless value.valid_encoding?
      value
    end

    def missing(kind, id)
      @unresolved["#{kind} #{id}"] = true
      "##{kind == 'static resource' ? 'staticResource' : kind}#{id}"
    end

    def type(id)
      value = id.negative? ? TYPES[-id - 1] : @types[id]&.first
      value || missing("type", id)
    end

    def property(id)
      if id.negative?
        value = PROPERTIES[-id - 1]
        return value if value && value != "-"
      elsif (item = @attributes[id])
        owner = type(item[0])
        reserve(owner.bytesize + item[2].bytesize)
        return "#{owner.rpartition('.').last}.#{item[2]}"
      end
      missing("property", id)
    end

    def named(id) = @strings[id] || missing("string", id)
    def static(id) = id.negative? ? "SystemResourceKey##{-id}" : property(id)
    def current = @stack.last&.fetch(:element)

    def read_records
      while @position < @bytes.size
        @records += 1
        raise Error, "BAML exceeds max_records." if @records > @params["max_records"]
        @start = @position
        @limit = @bytes.size
        code = byte
        raise Error, "Unknown BAML record." unless code.between?(1, RECORDS.size - 1)
        @counts[RECORDS[code]] += 1
        start = @position
        @limit = start + (WIDTH[code] || length)
        raise Error, "Invalid BAML record extent." unless @limit.between?(@position, @bytes.size)
        section = advance_section(code)
        decode(code, section)
        @position = @limit
        if code == 2
          close_section until @sections.empty?
          return
        end
      end
      raise Error, "BAML document ended before DocumentEnd."
    end

    # Deferred resource dictionaries store key locations relative to the
    # first value record. Match those locations only to actual element starts.
    def advance_section(code)
      close_section while @sections.any? && @start >= @sections.last[:end]
      section = @sections.last
      return if !section || section[:values]
      return section if section[:depth].positive? || [38, 39, 40, 48, 53, 54, 55].include?(code)
      section[:values] = section[:keys].to_h do |entry|
        target = @start + entry[:position]
        raise Error, "Invalid BAML dictionary position." unless target >= @start && target < section[:end]
        [target, entry]
      end
      nil
    end

    def close_section
      raise Error, "Missing BAML dictionary value." unless @sections.pop[:keys].all? { |entry| entry[:attached] }
    end

    def open_element(id, role)
      raise Error, "BAML exceeds max_elements." if @elements.size >= @params["max_elements"]
      parent = @stack.last
      value = @sections.last&.dig(:values, @start)
      value[:attached] = true if value
      scope = parent&.fetch(:scope)
      target = scope if scope.is_a?(String)
      item = { "index" => @elements.size, "parent" => current&.fetch("index"), "depth" => @stack.size, "type" => type(id),
        "property" => target, "role" => role, "name" => nil, "key" => value&.fetch(:key), "uid" => nil, "connection_id" => nil,
        "properties" => [], "content" => [] }
      charge(item["type"], target, item["key"])
      if %w[System.Windows.Data.MultiBinding System.Windows.Data.PriorityBinding].include?(current&.fetch("type"))
        target = parent[:target]
      end
      @elements << item
      @stack << { element: item, scope: nil, target: target, statics: value&.fetch(:statics) || parent&.fetch(:statics) }
    end

    def extension_name(name)
      label = name.rpartition(".").last.delete_suffix("Extension")
      %w[Static Type].include?(label) ? "x:#{label}" : label
    end

    def close_element(section)
      frame = @stack.pop
      return @unbalanced += 1 unless frame
      @unbalanced += 1 if frame[:scope]
      item = frame[:element]
      text = item["content"].first
      if item["role"] != "element"
        return unless (entry = section&.dig(:keys, -1))
        args = item["content"] + item["properties"].map { |p| "#{p['property'].rpartition('.').last}=#{p['value'] || '?'}" }
        key = "{#{extension_name(item['type'])}#{args.empty? ? '' : ' ' + args.join(', ')}}"
        reserve(key.bytesize)
        if item["role"] == "key"
          entry[:key] = key
        else
          entry[:statics] << (text || key)
        end
      elsif item["type"] == "System.Windows.Data.Binding"
        path = item["properties"].find { |p| p["property"] == "Binding.Path" }&.fetch("value") || text
        add_binding(item["index"], frame[:target], "Binding", path)
      elsif text && item["property"] && item["parent"] && %w[System.Windows.StaticResourceExtension System.Windows.DynamicResourceExtension].include?(item["type"])
        reference(item["property"], extension_name(item["type"]), text)
      end
    end

    def add_binding(index, name, kind, path)
      charge(name, path)
      @bindings << { "element" => index, "property" => name, "kind" => kind, "path" => path }
    end

    def reference(name, kind, key)
      return unless current
      charge(name, key)
      @references << { "element" => current["index"], "property" => name, "kind" => kind, "key" => key }
    end

    def add(name, kind, value, converter = nil)
      return @unbalanced += 1 unless current
      reserve(160)
      charge(name, value, converter)
      current["properties"] << { "property" => name, "value_kind" => kind, "value" => value, "converter" => converter }
    end

    def custom(id)
      size = @limit - @position
      case id
      when 137 then size == 2 ? property(short) : "#{type(short).rpartition('.').last}.#{string}"
      when 46 then (byte.zero? ? "False" : "True") if size == 1
      when 195 then int.to_s if size == 4
      when 615 then string
      when 744
        kind = byte
        return format("#%08X", int & 0xffffffff) if kind == 1 && size == 5
        string if kind == 2
      end
    end

    def extension(name, flags, value)
      id = flags & 0xfff
      arg = if flags.anybits?(0x2000) then "{x:Static #{static(value)}}"
      elsif flags.anybits?(0x4000) then "{x:Type #{type(value)}}"
      elsif id == 634 then property(value)
      elsif id == 602 then static(value)
      elsif id == 691 then type(value)
      else named(value)
      end
      converter = type(-id)
      label = extension_name(converter)
      add(name, "extension", "{#{label} #{arg}}", converter)
      reference(name, label, arg) if id == 603 || id == 189
      add_binding(current["index"], name, label, arg) if id == 634 && current
    end

    def literal(code)
      id, value = short, string
      converter = type(short) if code == 36
      name = property(id)
      if current && (@attributes.dig(id, 1) == 3 || %w[FrameworkElement.Name FrameworkContentElement.Name].include?(name))
        charge(value)
        current["name"] = value
      end
      add(name, converter ? "converted" : "literal", value, converter)
    end

    def directive(code)
      value, label = string, named(short)
      if code == 25 && current
        charge(value)
        current[label.downcase] = value if %w[Name Key Uid].include?(label)
        @class_name = value if label == "Class"
      end
      add("#{code == 25 ? 'x' : 'PresentationOptions'}:#{label}", "directive", value)
    end

    def resource(code, section)
      case code
      when 37
        finish = @limit + int
        raise Error, "Invalid deferred resource extent." unless finish.between?(@limit, @sections.last&.fetch(:end) || @bytes.size)
        @sections << { end: finish, keys: [], depth: 0, values: nil }
      when 38, 39, 40
        id = short
        byte unless code == 38
        position = int
        if section
          key = code == 38 ? named(id) : "{x:Type #{type(id)}}" unless code == 40
          reserve(192 + (key&.bytesize || 0))
          section[:keys] << { key: key, position: position, statics: [] }
          section[:depth] += 1 if code == 40
        end
        open_element(id, "key") if code == 40
      when 48
        section[:depth] += 1 if section
        open_element(short, "static-resource")
      when 55
        flags, id = byte, short
        key = if flags.anybits?(1) then "{x:Type #{type(id)}}"
        elsif flags.anybits?(2) then "{x:Static #{static(id)}}"
        else named(id)
        end
        reserve(8 + key.bytesize)
        section&.dig(:keys, -1, :statics)&.push(key)
      when 56
        name, index = property(short), short
        key = @stack.last&.dig(:statics, index) if index >= 0
        key ||= missing("static resource", index)
        add(name, "static-resource", "{StaticResource #{key}}")
        reference(name, "StaticResource", key)
      end
    end

    def decode(code, section)
      case code
      when 3, 47 then open_element(short, "element")
      when 4, 41, 49
        close_element(section)
        section[:depth] -= 1 if code != 4 && section && section[:depth].positive?
      when 5, 36 then literal(code)
      when 6
        name, id = property(short), short & ~0x4000
        value = custom(id)
        @undecoded += 1 unless value
        add(name, "custom", value, type(-id))
      when 7, 9, 11, 13, 42
        raise Error, "A BAML property must open directly inside an element." unless current && !@stack.last[:scope]
        @stack.last[:scope] = code == 42 ? :constructor : property(short)
      when 8, 10, 12, 14, 43
        scope = @stack.last&.fetch(:scope)
        if scope && (scope == :constructor) == (code == 43)
          @stack.last[:scope] = nil
        else
          @unbalanced += 1
        end
      when 15, 16, 17, 44, 51
        value = case code
        when 44 then "{x:Type #{type(short)}}"
        when 51 then named(short)
        else string
        end
        return @unbalanced += 1 unless current
        charge(value)
        current["content"] << value
      when 18, 19 then add(property(short), "event", string)
      when 20
        prefix, uri, count = string, string, short
        reserve(96 + 8 * [0, count].max)
        names = Array.new([0, count].max) do
          id = short
          @assemblies[id] || "#assembly#{id}"
        end
        charge(prefix, uri, *names)
        @namespaces << { "prefix" => prefix, "namespace" => uri, "assemblies" => names }
      when 25, 52 then directive(code)
      when 27
        xml, clr, assembly = string, string, @assemblies[short]
        charge(xml, clr, assembly)
        @mappings << { "xml_namespace" => xml, "clr_namespace" => clr, "assembly" => assembly }
      when 28 then @assemblies[short] = string
      when 29, 30
        id, owner = short, short & 0xfff
        @types[id] = [string, owner]
      when 31 then @attributes[short] = [short, byte, string]
      when 32
        id, value = short, string
        @strings[id] = value if id >= 0
      when 33 then add(property(short), "string", named(short))
      when 34 then add(property(short), "type", "{x:Type #{type(short)}}")
      when 35 then extension(property(short), short, short)
      when 37, 38, 39, 40, 48, 55, 56 then resource(code, section)
      when 45
        return @unbalanced += 1 unless current
        current["connection_id"] = int
      end
    end

    def coverage
      limits = []
      limits << "#{@bytes.size - @position} byte(s) follow DocumentEnd and were not read." if @position < @bytes.size
      if @unresolved.any?
        limits << "#{@unresolved.size} type, property, string or static resource ID(s) are not declared before use and are shown as #IDs: #{@unresolved.keys.first(8).join(', ')}."
      end
      limits << "#{@unbalanced} record(s) end or attach to an element that is not open." if @unbalanced.positive?
      scopes = @stack.size + @stack.count { |f| f[:scope] }
      limits << "#{scopes} element or property scope(s) are still open at DocumentEnd." if scopes.positive?
      if @undecoded.positive?
        limits << "#{@undecoded} binary-serialized value(s), such as path geometry or point collections, are named by serializer and not decoded."
      end
      status = limits.empty? ? "complete" : "partial"
      if @elements.any? { |item| item["properties"].any? { |p| p["value"]&.include?("SystemResourceKey#") } }
        limits << "WPF system resource keys (SystemColors, SystemFonts, SystemParameters) are shown by their BAML ID, not their name."
      end
      [limits, status]
    end

    # Wire IDs are the negative, one-based positions in the WPF tables.
    # Derived from dotnet/wpf bddc4298 through REA. See baml-LICENSE.txt.
    TYPES = %w[
      System.Windows.Controls.AccessText System.Windows.Controls.AdornedElementPlaceholder System.Windows.Documents.Adorner
      System.Windows.Documents.AdornerDecorator System.Windows.Documents.AdornerLayer
      System.Windows.Media.Media3D.AffineTransform3D System.Windows.Media.Media3D.AmbientLight
      System.Windows.Documents.AnchoredBlock System.Windows.Media.Animation.Animatable
      System.Windows.Media.Animation.AnimationClock System.Windows.Media.Animation.AnimationTimeline
      System.Windows.Application System.Windows.Media.ArcSegment System.Windows.Markup.ArrayExtension
      System.Windows.Media.Media3D.AxisAngleRotation3D System.Windows.Media.Converters.BaseIListConverter
      System.Windows.Media.Animation.BeginStoryboard System.Windows.Media.Effects.BevelBitmapEffect
      System.Windows.Media.BezierSegment System.Windows.Data.Binding System.Windows.Data.BindingBase
      System.Windows.Data.BindingExpression System.Windows.Data.BindingExpressionBase
      System.Windows.Data.BindingListCollectionView System.Windows.Media.Imaging.BitmapDecoder
      System.Windows.Media.Effects.BitmapEffect System.Windows.Media.Effects.BitmapEffectCollection
      System.Windows.Media.Effects.BitmapEffectGroup System.Windows.Media.Effects.BitmapEffectInput
      System.Windows.Media.Imaging.BitmapEncoder System.Windows.Media.Imaging.BitmapFrame
      System.Windows.Media.Imaging.BitmapImage System.Windows.Media.Imaging.BitmapMetadata
      System.Windows.Media.Imaging.BitmapPalette System.Windows.Media.Imaging.BitmapSource System.Windows.Documents.Block
      System.Windows.Documents.BlockUIContainer System.Windows.Media.Effects.BlurBitmapEffect
      System.Windows.Media.Imaging.BmpBitmapDecoder System.Windows.Media.Imaging.BmpBitmapEncoder
      System.Windows.Documents.Bold System.Windows.Media.Converters.BoolIListConverter System.Boolean
      System.Windows.Media.Animation.BooleanAnimationBase System.Windows.Media.Animation.BooleanAnimationUsingKeyFrames
      System.ComponentModel.BooleanConverter System.Windows.Media.Animation.BooleanKeyFrame
      System.Windows.Media.Animation.BooleanKeyFrameCollection System.Windows.Controls.BooleanToVisibilityConverter
      System.Windows.Controls.Border System.Windows.Controls.BorderGapMaskConverter System.Windows.Media.Brush
      System.Windows.Media.BrushConverter System.Windows.Controls.Primitives.BulletDecorator System.Windows.Controls.Button
      System.Windows.Controls.Primitives.ButtonBase System.Byte System.Windows.Media.Animation.ByteAnimation
      System.Windows.Media.Animation.ByteAnimationBase System.Windows.Media.Animation.ByteAnimationUsingKeyFrames
      System.ComponentModel.ByteConverter System.Windows.Media.Animation.ByteKeyFrame
      System.Windows.Media.Animation.ByteKeyFrameCollection System.Windows.Media.Imaging.CachedBitmap
      System.Windows.Media.Media3D.Camera System.Windows.Controls.Canvas System.Char
      System.Windows.Media.Animation.CharAnimationBase System.Windows.Media.Animation.CharAnimationUsingKeyFrames
      System.ComponentModel.CharConverter System.Windows.Media.Converters.CharIListConverter
      System.Windows.Media.Animation.CharKeyFrame System.Windows.Media.Animation.CharKeyFrameCollection
      System.Windows.Controls.CheckBox System.Windows.Media.Animation.Clock System.Windows.Media.Animation.ClockController
      System.Windows.Media.Animation.ClockGroup System.Windows.Data.CollectionContainer System.Windows.Data.CollectionView
      System.Windows.Data.CollectionViewSource System.Windows.Media.Color System.Windows.Media.Animation.ColorAnimation
      System.Windows.Media.Animation.ColorAnimationBase System.Windows.Media.Animation.ColorAnimationUsingKeyFrames
      System.Windows.Media.Imaging.ColorConvertedBitmap System.Windows.ColorConvertedBitmapExtension
      System.Windows.Media.ColorConverter System.Windows.Media.Animation.ColorKeyFrame
      System.Windows.Media.Animation.ColorKeyFrameCollection System.Windows.Controls.ColumnDefinition
      System.Windows.Media.CombinedGeometry System.Windows.Controls.ComboBox System.Windows.Controls.ComboBoxItem
      System.Windows.Input.CommandConverter System.Windows.ComponentResourceKey
      System.Windows.Markup.ComponentResourceKeyConverter System.Windows.Media.CompositionTarget System.Windows.Condition
      System.Windows.Media.ContainerVisual System.Windows.Controls.ContentControl System.Windows.ContentElement
      System.Windows.Controls.ContentPresenter System.Windows.Markup.ContentPropertyAttribute
      System.Windows.Markup.ContentWrapperAttribute System.Windows.Controls.ContextMenu
      System.Windows.Controls.ContextMenuService System.Windows.Controls.Control System.Windows.Controls.ControlTemplate
      System.Windows.Media.Animation.ControllableStoryboardAction System.Windows.CornerRadius
      System.Windows.CornerRadiusConverter System.Windows.Media.Imaging.CroppedBitmap System.Globalization.CultureInfo
      System.ComponentModel.CultureInfoConverter System.Windows.CultureInfoIetfLanguageTagConverter
      System.Windows.Input.Cursor System.Windows.Input.CursorConverter System.Windows.Media.DashStyle
      System.Windows.Data.DataChangedEventManager System.Windows.DataTemplate System.Windows.DataTemplateKey
      System.Windows.DataTrigger System.DateTime System.ComponentModel.DateTimeConverter
      System.Windows.Markup.DateTimeConverter2 System.Decimal System.Windows.Media.Animation.DecimalAnimation
      System.Windows.Media.Animation.DecimalAnimationBase System.Windows.Media.Animation.DecimalAnimationUsingKeyFrames
      System.ComponentModel.DecimalConverter System.Windows.Media.Animation.DecimalKeyFrame
      System.Windows.Media.Animation.DecimalKeyFrameCollection System.Windows.Controls.Decorator
      System.Windows.Controls.DefinitionBase System.Windows.DependencyObject System.Windows.DependencyProperty
      System.Windows.Markup.DependencyPropertyConverter System.Windows.DialogResultConverter
      System.Windows.Media.Media3D.DiffuseMaterial System.Windows.Media.Media3D.DirectionalLight
      System.Windows.Media.Animation.DiscreteBooleanKeyFrame System.Windows.Media.Animation.DiscreteByteKeyFrame
      System.Windows.Media.Animation.DiscreteCharKeyFrame System.Windows.Media.Animation.DiscreteColorKeyFrame
      System.Windows.Media.Animation.DiscreteDecimalKeyFrame System.Windows.Media.Animation.DiscreteDoubleKeyFrame
      System.Windows.Media.Animation.DiscreteInt16KeyFrame System.Windows.Media.Animation.DiscreteInt32KeyFrame
      System.Windows.Media.Animation.DiscreteInt64KeyFrame System.Windows.Media.Animation.DiscreteMatrixKeyFrame
      System.Windows.Media.Animation.DiscreteObjectKeyFrame System.Windows.Media.Animation.DiscretePoint3DKeyFrame
      System.Windows.Media.Animation.DiscretePointKeyFrame System.Windows.Media.Animation.DiscreteQuaternionKeyFrame
      System.Windows.Media.Animation.DiscreteRectKeyFrame System.Windows.Media.Animation.DiscreteRotation3DKeyFrame
      System.Windows.Media.Animation.DiscreteSingleKeyFrame System.Windows.Media.Animation.DiscreteSizeKeyFrame
      System.Windows.Media.Animation.DiscreteStringKeyFrame System.Windows.Media.Animation.DiscreteThicknessKeyFrame
      System.Windows.Media.Animation.DiscreteVector3DKeyFrame System.Windows.Media.Animation.DiscreteVectorKeyFrame
      System.Windows.Controls.DockPanel System.Windows.Controls.Primitives.DocumentPageView
      System.Windows.Documents.DocumentReference System.Windows.Controls.DocumentViewer
      System.Windows.Controls.Primitives.DocumentViewerBase System.Double System.Windows.Media.Animation.DoubleAnimation
      System.Windows.Media.Animation.DoubleAnimationBase System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
      System.Windows.Media.Animation.DoubleAnimationUsingPath System.Windows.Media.DoubleCollection
      System.Windows.Media.DoubleCollectionConverter System.ComponentModel.DoubleConverter
      System.Windows.Media.Converters.DoubleIListConverter System.Windows.Media.Animation.DoubleKeyFrame
      System.Windows.Media.Animation.DoubleKeyFrameCollection System.Windows.Media.Drawing System.Windows.Media.DrawingBrush
      System.Windows.Media.DrawingCollection System.Windows.Media.DrawingContext System.Windows.Media.DrawingGroup
      System.Windows.Media.DrawingImage System.Windows.Media.DrawingVisual System.Windows.Media.Effects.DropShadowBitmapEffect
      System.Windows.Duration System.Windows.DurationConverter System.Windows.DynamicResourceExtension
      System.Windows.DynamicResourceExtensionConverter System.Windows.Shapes.Ellipse System.Windows.Media.EllipseGeometry
      System.Windows.Media.Effects.EmbossBitmapEffect System.Windows.Media.Media3D.EmissiveMaterial
      System.ComponentModel.EnumConverter System.Windows.EventManager System.Windows.EventSetter System.Windows.EventTrigger
      System.Windows.Controls.Expander System.Windows.Expression System.Windows.ExpressionConverter
      System.Windows.Documents.Figure System.Windows.FigureLength System.Windows.FigureLengthConverter
      System.Windows.Documents.FixedDocument System.Windows.Documents.FixedDocumentSequence System.Windows.Documents.FixedPage
      System.Windows.Documents.Floater System.Windows.Documents.FlowDocument System.Windows.Controls.FlowDocumentPageViewer
      System.Windows.Controls.FlowDocumentReader System.Windows.Controls.FlowDocumentScrollViewer
      System.Windows.Input.FocusManager System.Windows.Media.FontFamily System.Windows.Media.FontFamilyConverter
      System.Windows.FontSizeConverter System.Windows.FontStretch System.Windows.FontStretchConverter System.Windows.FontStyle
      System.Windows.FontStyleConverter System.Windows.FontWeight System.Windows.FontWeightConverter
      System.Windows.Media.Imaging.FormatConvertedBitmap System.Windows.Controls.Frame System.Windows.FrameworkContentElement
      System.Windows.FrameworkElement System.Windows.FrameworkElementFactory System.Windows.FrameworkPropertyMetadata
      System.Windows.FrameworkPropertyMetadataOptions System.Windows.Documents.FrameworkRichTextComposition
      System.Windows.FrameworkTemplate System.Windows.Documents.FrameworkTextComposition System.Windows.Freezable
      System.Windows.Media.GeneralTransform System.Windows.Media.GeneralTransformCollection
      System.Windows.Media.GeneralTransformGroup System.Windows.Media.Geometry System.Windows.Media.Media3D.Geometry3D
      System.Windows.Media.GeometryCollection System.Windows.Media.GeometryConverter System.Windows.Media.GeometryDrawing
      System.Windows.Media.GeometryGroup System.Windows.Media.Media3D.GeometryModel3D System.Windows.Ink.GestureRecognizer
      System.Windows.Media.Imaging.GifBitmapDecoder System.Windows.Media.Imaging.GifBitmapEncoder
      System.Windows.Media.GlyphRun System.Windows.Media.GlyphRunDrawing System.Windows.Media.GlyphTypeface
      System.Windows.Documents.Glyphs System.Windows.Media.GradientBrush System.Windows.Media.GradientStop
      System.Windows.Media.GradientStopCollection System.Windows.Controls.Grid System.Windows.GridLength
      System.Windows.GridLengthConverter System.Windows.Controls.GridSplitter System.Windows.Controls.GridView
      System.Windows.Controls.GridViewColumn System.Windows.Controls.GridViewColumnHeader
      System.Windows.Controls.GridViewHeaderRowPresenter System.Windows.Controls.GridViewRowPresenter
      System.Windows.Controls.Primitives.GridViewRowPresenterBase System.Windows.Controls.GroupBox
      System.Windows.Controls.GroupItem System.Guid System.ComponentModel.GuidConverter System.Windows.Media.GuidelineSet
      System.Windows.Controls.HeaderedContentControl System.Windows.Controls.HeaderedItemsControl
      System.Windows.HierarchicalDataTemplate System.Windows.Media.HostVisual System.Windows.Documents.Hyperlink
      System.Windows.Markup.IAddChild System.Windows.Markup.IAddChildInternal System.Windows.Input.ICommand
      System.Windows.Markup.IComponentConnector System.Windows.Markup.INameScope System.Windows.Markup.IStyleConnector
      System.Windows.Media.Imaging.IconBitmapDecoder System.Windows.Controls.Image System.Windows.Media.ImageBrush
      System.Windows.Media.ImageDrawing System.Windows.Media.ImageMetadata System.Windows.Media.ImageSource
      System.Windows.Media.ImageSourceConverter System.Windows.Media.Imaging.InPlaceBitmapMetadataWriter
      System.Windows.Controls.InkCanvas System.Windows.Controls.InkPresenter System.Windows.Documents.Inline
      System.Windows.Documents.InlineCollection System.Windows.Documents.InlineUIContainer System.Windows.Input.InputBinding
      System.Windows.Input.InputDevice System.Windows.Input.InputLanguageManager System.Windows.Input.InputManager
      System.Windows.Input.InputMethod System.Windows.Input.InputScope System.Windows.Input.InputScopeConverter
      System.Windows.Input.InputScopeName System.Windows.Input.InputScopeNameConverter System.Int16
      System.Windows.Media.Animation.Int16Animation System.Windows.Media.Animation.Int16AnimationBase
      System.Windows.Media.Animation.Int16AnimationUsingKeyFrames System.ComponentModel.Int16Converter
      System.Windows.Media.Animation.Int16KeyFrame System.Windows.Media.Animation.Int16KeyFrameCollection System.Int32
      System.Windows.Media.Animation.Int32Animation System.Windows.Media.Animation.Int32AnimationBase
      System.Windows.Media.Animation.Int32AnimationUsingKeyFrames System.Windows.Media.Int32Collection
      System.Windows.Media.Int32CollectionConverter System.ComponentModel.Int32Converter
      System.Windows.Media.Animation.Int32KeyFrame System.Windows.Media.Animation.Int32KeyFrameCollection
      System.Windows.Int32Rect System.Windows.Int32RectConverter System.Int64 System.Windows.Media.Animation.Int64Animation
      System.Windows.Media.Animation.Int64AnimationBase System.Windows.Media.Animation.Int64AnimationUsingKeyFrames
      System.ComponentModel.Int64Converter System.Windows.Media.Animation.Int64KeyFrame
      System.Windows.Media.Animation.Int64KeyFrameCollection System.Windows.Documents.Italic
      System.Windows.Controls.ItemCollection System.Windows.Controls.ItemsControl System.Windows.Controls.ItemsPanelTemplate
      System.Windows.Controls.ItemsPresenter System.Windows.Navigation.JournalEntry
      System.Windows.Navigation.JournalEntryListConverter System.Windows.Navigation.JournalEntryUnifiedViewConverter
      System.Windows.Media.Imaging.JpegBitmapDecoder System.Windows.Media.Imaging.JpegBitmapEncoder
      System.Windows.Input.KeyBinding System.Windows.Input.KeyConverter System.Windows.Input.KeyGesture
      System.Windows.Input.KeyGestureConverter System.Windows.Media.Animation.KeySpline System.Windows.KeySplineConverter
      System.Windows.Media.Animation.KeyTime System.Windows.KeyTimeConverter System.Windows.Input.KeyboardDevice
      System.Windows.Controls.Label System.Windows.Media.Imaging.LateBoundBitmapDecoder System.Windows.LengthConverter
      System.Windows.Media.Media3D.Light System.Windows.Shapes.Line System.Windows.Documents.LineBreak
      System.Windows.Media.LineGeometry System.Windows.Media.LineSegment System.Windows.Media.Animation.LinearByteKeyFrame
      System.Windows.Media.Animation.LinearColorKeyFrame System.Windows.Media.Animation.LinearDecimalKeyFrame
      System.Windows.Media.Animation.LinearDoubleKeyFrame System.Windows.Media.LinearGradientBrush
      System.Windows.Media.Animation.LinearInt16KeyFrame System.Windows.Media.Animation.LinearInt32KeyFrame
      System.Windows.Media.Animation.LinearInt64KeyFrame System.Windows.Media.Animation.LinearPoint3DKeyFrame
      System.Windows.Media.Animation.LinearPointKeyFrame System.Windows.Media.Animation.LinearQuaternionKeyFrame
      System.Windows.Media.Animation.LinearRectKeyFrame System.Windows.Media.Animation.LinearRotation3DKeyFrame
      System.Windows.Media.Animation.LinearSingleKeyFrame System.Windows.Media.Animation.LinearSizeKeyFrame
      System.Windows.Media.Animation.LinearThicknessKeyFrame System.Windows.Media.Animation.LinearVector3DKeyFrame
      System.Windows.Media.Animation.LinearVectorKeyFrame System.Windows.Documents.List System.Windows.Controls.ListBox
      System.Windows.Controls.ListBoxItem System.Windows.Data.ListCollectionView System.Windows.Documents.ListItem
      System.Windows.Controls.ListView System.Windows.Controls.ListViewItem System.Windows.Localization
      System.Windows.LostFocusEventManager System.Windows.Markup.MarkupExtension System.Windows.Media.Media3D.Material
      System.Windows.Media.Media3D.MaterialCollection System.Windows.Media.Media3D.MaterialGroup System.Windows.Media.Matrix
      System.Windows.Media.Media3D.Matrix3D System.Windows.Media.Media3D.Matrix3DConverter
      System.Windows.Media.Animation.MatrixAnimationBase System.Windows.Media.Animation.MatrixAnimationUsingKeyFrames
      System.Windows.Media.Animation.MatrixAnimationUsingPath System.Windows.Media.Media3D.MatrixCamera
      System.Windows.Media.MatrixConverter System.Windows.Media.Animation.MatrixKeyFrame
      System.Windows.Media.Animation.MatrixKeyFrameCollection System.Windows.Media.MatrixTransform
      System.Windows.Media.Media3D.MatrixTransform3D System.Windows.Media.MediaClock System.Windows.Controls.MediaElement
      System.Windows.Media.MediaPlayer System.Windows.Media.MediaTimeline System.Windows.Controls.Menu
      System.Windows.Controls.Primitives.MenuBase System.Windows.Controls.MenuItem
      System.Windows.Controls.MenuScrollingVisibilityConverter System.Windows.Media.Media3D.MeshGeometry3D
      System.Windows.Media.Media3D.Model3D System.Windows.Media.Media3D.Model3DCollection
      System.Windows.Media.Media3D.Model3DGroup System.Windows.Media.Media3D.ModelVisual3D
      System.Windows.Input.ModifierKeysConverter System.Windows.Input.MouseActionConverter System.Windows.Input.MouseBinding
      System.Windows.Input.MouseDevice System.Windows.Input.MouseGesture System.Windows.Input.MouseGestureConverter
      System.Windows.Data.MultiBinding System.Windows.Data.MultiBindingExpression System.Windows.MultiDataTrigger
      System.Windows.MultiTrigger System.Windows.NameScope System.Windows.Navigation.NavigationWindow
      System.Windows.Markup.NullExtension System.Windows.NullableBoolConverter System.ComponentModel.NullableConverter
      System.Windows.Media.NumberSubstitution System.Object System.Windows.Media.Animation.ObjectAnimationBase
      System.Windows.Media.Animation.ObjectAnimationUsingKeyFrames System.Windows.Data.ObjectDataProvider
      System.Windows.Media.Animation.ObjectKeyFrame System.Windows.Media.Animation.ObjectKeyFrameCollection
      System.Windows.Media.Media3D.OrthographicCamera System.Windows.Media.Effects.OuterGlowBitmapEffect
      System.Windows.Controls.Page System.Windows.Documents.PageContent System.Windows.Navigation.PageFunctionBase
      System.Windows.Controls.Panel System.Windows.Documents.Paragraph System.Windows.Media.Animation.ParallelTimeline
      System.Windows.Markup.ParserContext System.Windows.Controls.PasswordBox System.Windows.Shapes.Path
      System.Windows.Media.PathFigure System.Windows.Media.PathFigureCollection
      System.Windows.Media.PathFigureCollectionConverter System.Windows.Media.PathGeometry System.Windows.Media.PathSegment
      System.Windows.Media.PathSegmentCollection System.Windows.Media.Animation.PauseStoryboard System.Windows.Media.Pen
      System.Windows.Media.Media3D.PerspectiveCamera System.Windows.Media.PixelFormat
      System.Windows.Media.PixelFormatConverter System.Windows.Media.Imaging.PngBitmapDecoder
      System.Windows.Media.Imaging.PngBitmapEncoder System.Windows.Point System.Windows.Media.Media3D.Point3D
      System.Windows.Media.Animation.Point3DAnimation System.Windows.Media.Animation.Point3DAnimationBase
      System.Windows.Media.Animation.Point3DAnimationUsingKeyFrames System.Windows.Media.Media3D.Point3DCollection
      System.Windows.Media.Media3D.Point3DCollectionConverter System.Windows.Media.Media3D.Point3DConverter
      System.Windows.Media.Animation.Point3DKeyFrame System.Windows.Media.Animation.Point3DKeyFrameCollection
      System.Windows.Media.Media3D.Point4D System.Windows.Media.Media3D.Point4DConverter
      System.Windows.Media.Animation.PointAnimation System.Windows.Media.Animation.PointAnimationBase
      System.Windows.Media.Animation.PointAnimationUsingKeyFrames System.Windows.Media.Animation.PointAnimationUsingPath
      System.Windows.Media.PointCollection System.Windows.Media.PointCollectionConverter System.Windows.PointConverter
      System.Windows.Media.Converters.PointIListConverter System.Windows.Media.Animation.PointKeyFrame
      System.Windows.Media.Animation.PointKeyFrameCollection System.Windows.Media.Media3D.PointLight
      System.Windows.Media.Media3D.PointLightBase System.Windows.Media.PolyBezierSegment System.Windows.Media.PolyLineSegment
      System.Windows.Media.PolyQuadraticBezierSegment System.Windows.Shapes.Polygon System.Windows.Shapes.Polyline
      System.Windows.Controls.Primitives.Popup System.Windows.PresentationSource System.Windows.Data.PriorityBinding
      System.Windows.Data.PriorityBindingExpression System.Windows.Controls.ProgressBar
      System.Windows.Media.Media3D.ProjectionCamera System.Windows.PropertyPath System.Windows.PropertyPathConverter
      System.Windows.Media.QuadraticBezierSegment System.Windows.Media.Media3D.Quaternion
      System.Windows.Media.Animation.QuaternionAnimation System.Windows.Media.Animation.QuaternionAnimationBase
      System.Windows.Media.Animation.QuaternionAnimationUsingKeyFrames System.Windows.Media.Media3D.QuaternionConverter
      System.Windows.Media.Animation.QuaternionKeyFrame System.Windows.Media.Animation.QuaternionKeyFrameCollection
      System.Windows.Media.Media3D.QuaternionRotation3D System.Windows.Media.RadialGradientBrush
      System.Windows.Controls.RadioButton System.Windows.Controls.Primitives.RangeBase System.Windows.Rect
      System.Windows.Media.Media3D.Rect3D System.Windows.Media.Media3D.Rect3DConverter
      System.Windows.Media.Animation.RectAnimation System.Windows.Media.Animation.RectAnimationBase
      System.Windows.Media.Animation.RectAnimationUsingKeyFrames System.Windows.RectConverter
      System.Windows.Media.Animation.RectKeyFrame System.Windows.Media.Animation.RectKeyFrameCollection
      System.Windows.Shapes.Rectangle System.Windows.Media.RectangleGeometry System.Windows.Data.RelativeSource
      System.Windows.Media.Animation.RemoveStoryboard System.Windows.Media.RenderOptions
      System.Windows.Media.Imaging.RenderTargetBitmap System.Windows.Media.Animation.RepeatBehavior
      System.Windows.Media.Animation.RepeatBehaviorConverter System.Windows.Controls.Primitives.RepeatButton
      System.Windows.Controls.Primitives.ResizeGrip System.Windows.ResourceDictionary System.Windows.ResourceKey
      System.Windows.Media.Animation.ResumeStoryboard System.Windows.Controls.RichTextBox System.Windows.Media.RotateTransform
      System.Windows.Media.Media3D.RotateTransform3D System.Windows.Media.Media3D.Rotation3D
      System.Windows.Media.Animation.Rotation3DAnimation System.Windows.Media.Animation.Rotation3DAnimationBase
      System.Windows.Media.Animation.Rotation3DAnimationUsingKeyFrames System.Windows.Media.Animation.Rotation3DKeyFrame
      System.Windows.Media.Animation.Rotation3DKeyFrameCollection System.Windows.Input.RoutedCommand
      System.Windows.RoutedEvent System.Windows.Markup.RoutedEventConverter System.Windows.Input.RoutedUICommand
      System.Windows.RoutingStrategy System.Windows.Controls.RowDefinition System.Windows.Documents.Run
      System.Windows.Markup.RuntimeNamePropertyAttribute System.SByte System.ComponentModel.SByteConverter
      System.Windows.Media.ScaleTransform System.Windows.Media.Media3D.ScaleTransform3D
      System.Windows.Controls.Primitives.ScrollBar System.Windows.Controls.ScrollContentPresenter
      System.Windows.Controls.ScrollViewer System.Windows.Documents.Section System.Windows.Media.Animation.SeekStoryboard
      System.Windows.Controls.Primitives.Selector System.Windows.Controls.Separator
      System.Windows.Media.Animation.SetStoryboardSpeedRatio System.Windows.Setter System.Windows.SetterBase
      System.Windows.Shapes.Shape System.Single System.Windows.Media.Animation.SingleAnimation
      System.Windows.Media.Animation.SingleAnimationBase System.Windows.Media.Animation.SingleAnimationUsingKeyFrames
      System.ComponentModel.SingleConverter System.Windows.Media.Animation.SingleKeyFrame
      System.Windows.Media.Animation.SingleKeyFrameCollection System.Windows.Size System.Windows.Media.Media3D.Size3D
      System.Windows.Media.Media3D.Size3DConverter System.Windows.Media.Animation.SizeAnimation
      System.Windows.Media.Animation.SizeAnimationBase System.Windows.Media.Animation.SizeAnimationUsingKeyFrames
      System.Windows.SizeConverter System.Windows.Media.Animation.SizeKeyFrame
      System.Windows.Media.Animation.SizeKeyFrameCollection System.Windows.Media.SkewTransform
      System.Windows.Media.Animation.SkipStoryboardToFill System.Windows.Controls.Slider System.Windows.Media.SolidColorBrush
      System.Windows.Controls.SoundPlayerAction System.Windows.Documents.Span System.Windows.Media.Media3D.SpecularMaterial
      System.Windows.Controls.SpellCheck System.Windows.Media.Animation.SplineByteKeyFrame
      System.Windows.Media.Animation.SplineColorKeyFrame System.Windows.Media.Animation.SplineDecimalKeyFrame
      System.Windows.Media.Animation.SplineDoubleKeyFrame System.Windows.Media.Animation.SplineInt16KeyFrame
      System.Windows.Media.Animation.SplineInt32KeyFrame System.Windows.Media.Animation.SplineInt64KeyFrame
      System.Windows.Media.Animation.SplinePoint3DKeyFrame System.Windows.Media.Animation.SplinePointKeyFrame
      System.Windows.Media.Animation.SplineQuaternionKeyFrame System.Windows.Media.Animation.SplineRectKeyFrame
      System.Windows.Media.Animation.SplineRotation3DKeyFrame System.Windows.Media.Animation.SplineSingleKeyFrame
      System.Windows.Media.Animation.SplineSizeKeyFrame System.Windows.Media.Animation.SplineThicknessKeyFrame
      System.Windows.Media.Animation.SplineVector3DKeyFrame System.Windows.Media.Animation.SplineVectorKeyFrame
      System.Windows.Media.Media3D.SpotLight System.Windows.Controls.StackPanel System.Windows.Markup.StaticExtension
      System.Windows.StaticResourceExtension System.Windows.Controls.Primitives.StatusBar
      System.Windows.Controls.Primitives.StatusBarItem System.Windows.Controls.StickyNoteControl
      System.Windows.Media.Animation.StopStoryboard System.Windows.Media.Animation.Storyboard
      System.Windows.Media.StreamGeometry System.Windows.Media.StreamGeometryContext
      System.Windows.Resources.StreamResourceInfo System.String System.Windows.Media.Animation.StringAnimationBase
      System.Windows.Media.Animation.StringAnimationUsingKeyFrames System.ComponentModel.StringConverter
      System.Windows.Media.Animation.StringKeyFrame System.Windows.Media.Animation.StringKeyFrameCollection
      System.Windows.Ink.StrokeCollection System.Windows.StrokeCollectionConverter System.Windows.Style
      System.Windows.Input.Stylus System.Windows.Input.StylusDevice System.Windows.Controls.TabControl
      System.Windows.Controls.TabItem System.Windows.Controls.Primitives.TabPanel System.Windows.Documents.Table
      System.Windows.Documents.TableCell System.Windows.Documents.TableColumn System.Windows.Documents.TableRow
      System.Windows.Documents.TableRowGroup System.Windows.Input.TabletDevice System.Windows.TemplateBindingExpression
      System.Windows.TemplateBindingExpressionConverter System.Windows.TemplateBindingExtension
      System.Windows.TemplateBindingExtensionConverter System.Windows.TemplateKey System.Windows.Markup.TemplateKeyConverter
      System.Windows.Controls.TextBlock System.Windows.Controls.TextBox System.Windows.Controls.Primitives.TextBoxBase
      System.Windows.Input.TextComposition System.Windows.Input.TextCompositionManager System.Windows.TextDecoration
      System.Windows.TextDecorationCollection System.Windows.TextDecorationCollectionConverter System.Windows.Media.TextEffect
      System.Windows.Media.TextEffectCollection System.Windows.Documents.TextElement System.Windows.Controls.TextSearch
      System.Windows.ThemeDictionaryExtension System.Windows.Thickness System.Windows.Media.Animation.ThicknessAnimation
      System.Windows.Media.Animation.ThicknessAnimationBase System.Windows.Media.Animation.ThicknessAnimationUsingKeyFrames
      System.Windows.ThicknessConverter System.Windows.Media.Animation.ThicknessKeyFrame
      System.Windows.Media.Animation.ThicknessKeyFrameCollection System.Windows.Controls.Primitives.Thumb
      System.Windows.Controls.Primitives.TickBar System.Windows.Media.Imaging.TiffBitmapDecoder
      System.Windows.Media.Imaging.TiffBitmapEncoder System.Windows.Media.TileBrush System.TimeSpan
      System.ComponentModel.TimeSpanConverter System.Windows.Media.Animation.Timeline
      System.Windows.Media.Animation.TimelineCollection System.Windows.Media.Animation.TimelineGroup
      System.Windows.Controls.Primitives.ToggleButton System.Windows.Controls.ToolBar
      System.Windows.Controls.Primitives.ToolBarOverflowPanel System.Windows.Controls.Primitives.ToolBarPanel
      System.Windows.Controls.ToolBarTray System.Windows.Controls.ToolTip System.Windows.Controls.ToolTipService
      System.Windows.Controls.Primitives.Track System.Windows.Media.Transform System.Windows.Media.Media3D.Transform3D
      System.Windows.Media.Media3D.Transform3DCollection System.Windows.Media.Media3D.Transform3DGroup
      System.Windows.Media.TransformCollection System.Windows.Media.TransformConverter System.Windows.Media.TransformGroup
      System.Windows.Media.Imaging.TransformedBitmap System.Windows.Media.TranslateTransform
      System.Windows.Media.Media3D.TranslateTransform3D System.Windows.Controls.TreeView System.Windows.Controls.TreeViewItem
      System.Windows.Trigger System.Windows.TriggerAction System.Windows.TriggerBase System.Windows.Markup.TypeExtension
      System.Windows.Markup.TypeTypeConverter System.Windows.Documents.Typography System.Windows.UIElement System.UInt16
      System.ComponentModel.UInt16Converter System.UInt32 System.ComponentModel.UInt32Converter System.UInt64
      System.ComponentModel.UInt64Converter System.Windows.Media.Converters.UShortIListConverter
      System.Windows.Documents.Underline System.Windows.Controls.Primitives.UniformGrid System.Uri System.UriTypeConverter
      System.Windows.Controls.UserControl System.Windows.Controls.Validation System.Windows.Vector
      System.Windows.Media.Media3D.Vector3D System.Windows.Media.Animation.Vector3DAnimation
      System.Windows.Media.Animation.Vector3DAnimationBase System.Windows.Media.Animation.Vector3DAnimationUsingKeyFrames
      System.Windows.Media.Media3D.Vector3DCollection System.Windows.Media.Media3D.Vector3DCollectionConverter
      System.Windows.Media.Media3D.Vector3DConverter System.Windows.Media.Animation.Vector3DKeyFrame
      System.Windows.Media.Animation.Vector3DKeyFrameCollection System.Windows.Media.Animation.VectorAnimation
      System.Windows.Media.Animation.VectorAnimationBase System.Windows.Media.Animation.VectorAnimationUsingKeyFrames
      System.Windows.Media.VectorCollection System.Windows.Media.VectorCollectionConverter System.Windows.VectorConverter
      System.Windows.Media.Animation.VectorKeyFrame System.Windows.Media.Animation.VectorKeyFrameCollection
      System.Windows.Media.VideoDrawing System.Windows.Controls.ViewBase System.Windows.Controls.Viewbox
      System.Windows.Controls.Viewport3D System.Windows.Media.Media3D.Viewport3DVisual
      System.Windows.Controls.VirtualizingPanel System.Windows.Controls.VirtualizingStackPanel System.Windows.Media.Visual
      System.Windows.Media.Media3D.Visual3D System.Windows.Media.VisualBrush System.Windows.Media.VisualTarget
      System.Windows.WeakEventManager System.Windows.Markup.WhitespaceSignificantCollectionAttribute System.Windows.Window
      System.Windows.Media.Imaging.WmpBitmapDecoder System.Windows.Media.Imaging.WmpBitmapEncoder
      System.Windows.Controls.WrapPanel System.Windows.Media.Imaging.WriteableBitmap System.Windows.Markup.XamlBrushSerializer
      System.Windows.Markup.XamlInt32CollectionSerializer System.Windows.Markup.XamlPathDataSerializer
      System.Windows.Markup.XamlPoint3DCollectionSerializer System.Windows.Markup.XamlPointCollectionSerializer
      System.Windows.Markup.XamlReader System.Windows.Markup.XamlStyleSerializer System.Windows.Markup.XamlTemplateSerializer
      System.Windows.Markup.XamlVector3DCollectionSerializer System.Windows.Markup.XamlWriter
      System.Windows.Data.XmlDataProvider System.Windows.Markup.XmlLangPropertyAttribute System.Windows.Markup.XmlLanguage
      System.Windows.Markup.XmlLanguageConverter System.Windows.Data.XmlNamespaceMapping
      System.Windows.Documents.ZoomPercentageConverter
    ].freeze
    PROPERTIES = %w[
      AccessText.Text BeginStoryboard.Storyboard BitmapEffectGroup.Children Border.Background Border.BorderBrush
      Border.BorderThickness ButtonBase.Command ButtonBase.CommandParameter ButtonBase.CommandTarget ButtonBase.IsPressed
      ColumnDefinition.MaxWidth ColumnDefinition.MinWidth ColumnDefinition.Width ContentControl.Content
      ContentControl.ContentTemplate ContentControl.ContentTemplateSelector ContentControl.HasContent ContentElement.Focusable
      ContentPresenter.Content ContentPresenter.ContentSource ContentPresenter.ContentTemplate
      ContentPresenter.ContentTemplateSelector ContentPresenter.RecognizesAccessKey Control.Background Control.BorderBrush
      Control.BorderThickness Control.FontFamily Control.FontSize Control.FontStretch Control.FontStyle Control.FontWeight
      Control.Foreground Control.HorizontalContentAlignment Control.IsTabStop Control.Padding Control.TabIndex
      Control.Template Control.VerticalContentAlignment DockPanel.Dock DockPanel.LastChildFill DocumentViewerBase.Document
      DrawingGroup.Children FlowDocumentReader.Document FlowDocumentScrollViewer.Document FrameworkContentElement.Style
      FrameworkElement.FlowDirection FrameworkElement.Height FrameworkElement.HorizontalAlignment FrameworkElement.Margin
      FrameworkElement.MaxHeight FrameworkElement.MaxWidth FrameworkElement.MinHeight FrameworkElement.MinWidth
      FrameworkElement.Name FrameworkElement.Style FrameworkElement.VerticalAlignment FrameworkElement.Width
      GeneralTransformGroup.Children GeometryGroup.Children GradientBrush.GradientStops Grid.Column Grid.ColumnSpan Grid.Row
      Grid.RowSpan GridViewColumn.Header HeaderedContentControl.HasHeader HeaderedContentControl.Header
      HeaderedContentControl.HeaderTemplate HeaderedContentControl.HeaderTemplateSelector HeaderedItemsControl.HasHeader
      HeaderedItemsControl.Header HeaderedItemsControl.HeaderTemplate HeaderedItemsControl.HeaderTemplateSelector
      Hyperlink.NavigateUri Image.Source Image.Stretch ItemsControl.ItemContainerStyle ItemsControl.ItemContainerStyleSelector
      ItemsControl.ItemTemplate ItemsControl.ItemTemplateSelector ItemsControl.ItemsPanel ItemsControl.ItemsSource
      MaterialGroup.Children Model3DGroup.Children Page.Content Panel.Background Path.Data PathFigure.Segments
      PathGeometry.Figures Popup.Child Popup.IsOpen Popup.Placement Popup.PopupAnimation RowDefinition.Height
      RowDefinition.MaxHeight RowDefinition.MinHeight ScrollViewer.CanContentScroll ScrollViewer.HorizontalScrollBarVisibility
      ScrollViewer.VerticalScrollBarVisibility Shape.Fill Shape.Stroke Shape.StrokeThickness TextBlock.Background
      TextBlock.FontFamily TextBlock.FontSize TextBlock.FontStretch TextBlock.FontStyle TextBlock.FontWeight
      TextBlock.Foreground TextBlock.Text TextBlock.TextDecorations TextBlock.TextTrimming TextBlock.TextWrapping TextBox.Text
      TextElement.Background TextElement.FontFamily TextElement.FontSize TextElement.FontStretch TextElement.FontStyle
      TextElement.FontWeight TextElement.Foreground TimelineGroup.Children Track.IsDirectionReversed Track.Maximum
      Track.Minimum Track.Orientation Track.Value Track.ViewportSize Transform3DGroup.Children TransformGroup.Children
      UIElement.ClipToBounds UIElement.Focusable UIElement.IsEnabled UIElement.RenderTransform UIElement.Visibility
      Viewport3D.Children - AdornedElementPlaceholder.Child AdornerDecorator.Child AnchoredBlock.Blocks ArrayExtension.Items
      BlockUIContainer.Child Bold.Inlines BooleanAnimationUsingKeyFrames.KeyFrames Border.Child BulletDecorator.Child
      Button.Content ButtonBase.Content ByteAnimationUsingKeyFrames.KeyFrames Canvas.Children
      CharAnimationUsingKeyFrames.KeyFrames CheckBox.Content ColorAnimationUsingKeyFrames.KeyFrames ComboBox.Items
      ComboBoxItem.Content ContextMenu.Items ControlTemplate.VisualTree DataTemplate.VisualTree DataTrigger.Setters
      DecimalAnimationUsingKeyFrames.KeyFrames Decorator.Child DockPanel.Children DocumentViewer.Document
      DoubleAnimationUsingKeyFrames.KeyFrames EventTrigger.Actions Expander.Content Figure.Blocks FixedDocument.Pages
      FixedDocumentSequence.References FixedPage.Children Floater.Blocks FlowDocument.Blocks FlowDocumentPageViewer.Document
      FrameworkTemplate.VisualTree Grid.Children GridView.Columns GridViewColumnHeader.Content GroupBox.Content
      GroupItem.Content HeaderedContentControl.Content HeaderedItemsControl.Items HierarchicalDataTemplate.VisualTree
      Hyperlink.Inlines InkCanvas.Children InkPresenter.Child InlineUIContainer.Child InputScopeName.NameValue
      Int16AnimationUsingKeyFrames.KeyFrames Int32AnimationUsingKeyFrames.KeyFrames Int64AnimationUsingKeyFrames.KeyFrames
      Italic.Inlines ItemsControl.Items ItemsPanelTemplate.VisualTree Label.Content LinearGradientBrush.GradientStops
      List.ListItems ListBox.Items ListBoxItem.Content ListItem.Blocks ListView.Items ListViewItem.Content
      MatrixAnimationUsingKeyFrames.KeyFrames Menu.Items MenuBase.Items MenuItem.Items ModelVisual3D.Children
      MultiBinding.Bindings MultiDataTrigger.Setters MultiTrigger.Setters ObjectAnimationUsingKeyFrames.KeyFrames
      PageContent.Child PageFunctionBase.Content Panel.Children Paragraph.Inlines ParallelTimeline.Children
      Point3DAnimationUsingKeyFrames.KeyFrames PointAnimationUsingKeyFrames.KeyFrames PriorityBinding.Bindings
      QuaternionAnimationUsingKeyFrames.KeyFrames RadialGradientBrush.GradientStops RadioButton.Content
      RectAnimationUsingKeyFrames.KeyFrames RepeatButton.Content RichTextBox.Document
      Rotation3DAnimationUsingKeyFrames.KeyFrames Run.Text ScrollViewer.Content Section.Blocks Selector.Items
      SingleAnimationUsingKeyFrames.KeyFrames SizeAnimationUsingKeyFrames.KeyFrames Span.Inlines StackPanel.Children
      StatusBar.Items StatusBarItem.Content Storyboard.Children StringAnimationUsingKeyFrames.KeyFrames Style.Setters
      TabControl.Items TabItem.Content TabPanel.Children Table.RowGroups TableCell.Blocks TableRow.Cells TableRowGroup.Rows
      TextBlock.Inlines ThicknessAnimationUsingKeyFrames.KeyFrames ToggleButton.Content ToolBar.Items
      ToolBarOverflowPanel.Children ToolBarPanel.Children ToolBarTray.ToolBars ToolTip.Content TreeView.Items
      TreeViewItem.Items Trigger.Setters Underline.Inlines UniformGrid.Children UserControl.Content
      Vector3DAnimationUsingKeyFrames.KeyFrames VectorAnimationUsingKeyFrames.KeyFrames Viewbox.Child
      Viewport3DVisual.Children VirtualizingPanel.Children VirtualizingStackPanel.Children Window.Content WrapPanel.Children
      XmlDataProvider.XmlSerializer
    ].freeze
  end
end
