import Foundation
import FoundationModels

@Generable
struct Plan {
    @Guide(description: "A concise name for the app, up to four words.")
    var title: String
    @Guide(description: "Pick the primary supported behavior. Use records for a log, tracker, inventory, library, journal, personal database, list of entries or form. Choose unsupported if no behavior fits.", .anyOf(["records","notes","tasks","timer","counter","unsupported"]))
    var kind: String
    @Guide(description: "For records, list 2 to 7 concrete field labels, in display order. Examples: Title, Author, Rating. Do not include values, IDs or actions.")
    var fields: [String]
}

guard SystemLanguageModel.default.availability == .available else { exit(2) }
let session = LanguageModelSession(instructions: "Interpret a user's plain-language request as a local web app. Don't add unrelated functions. A records app lets people add, edit, search, and delete rows. A notes app edits one text document. Tasks are checklists. A timer is a countdown. A counter increments and decrements. Return unsupported when none is sufficient.")
let text = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
let response = try await session.respond(to: text, generating: Plan.self, options: GenerationOptions(sampling: .greedy))
print(response.content.generatedContent.jsonString)
