module Rea
  module Database
    extend self

    def inspect_bytes(bytes, table: nil, row_limit: 20, row_offset: 0, columns: nil)
      require "sqlite3"
      raise Error, "Supply a checkpointed SQLite snapshot in rollback journal mode." if bytes.getbyte(18) == 2
      db = SQLite3::Database.new(":memory:")
      db.deserialize(bytes)
      db.execute("PRAGMA trusted_schema = OFF")
      db.execute("PRAGMA query_only = ON")
      tables = db.execute("PRAGMA main.table_list").filter_map do |_, name, type, count|
        next if name.start_with?("sqlite_")
        names = type == "table" ? db.execute("SELECT name FROM pragma_table_info(?)", [name]).flatten : []
        { "name" => name, "type" => type, "column_count" => count, "columns" => names }
      end.sort_by { |t| t["name"] }
      result = { "tables" => tables, "schema" => db.execute("SELECT type, name, sql FROM sqlite_schema ORDER BY name") }
      return result unless table
      raise Error, "Choose an ordinary table." unless tables.any? { |t| t["name"] == table && t["type"] == "table" }
      raise Error, "Choose 1–500 rows and a non-negative offset." unless row_limit.between?(1, 500) && row_offset.between?(0, 2**63 - 1)
      names = db.execute("SELECT name FROM pragma_table_info(?)", [table]).flatten
      columns ||= names
      raise Error, "Choose existing columns." unless columns.any? && columns.uniq == columns && (columns - names).empty?
      sql = "SELECT #{columns.map { |name| quote(name) }.join(", ")} FROM main.#{quote(table)} LIMIT ? OFFSET ?"
      values = []
      budget = 16 << 20
      db.execute(sql, [row_limit, row_offset]) do |row|
        row = row.map do |cell|
          if cell.is_a?(String) && (cell.encoding == Encoding::BINARY || !cell.valid_encoding?)
            { "hex" => cell.unpack1("H*") }
          elsif cell.is_a?(Integer) && cell.abs >= 2**53
            cell.to_s
          elsif cell.is_a?(Float) && !cell.finite?
            cell.to_s
          else
            cell
          end
        end
        budget -= JSON.generate(row).bytesize
        raise Error, "Select fewer rows or columns to fit 16 MiB." if budget.negative?
        values << row
      end
      result.merge("rows" => { "columns" => columns, "values" => values })
    rescue SQLite3::Exception, EncodingError
      raise Error, "Invalid or unsupported SQLite snapshot."
    ensure
      db&.close
    end

    def quote(value)
      '"' + value.gsub('"', '""') + '"'
    end
  end
end
