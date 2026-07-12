# Ada Coding Style Guidelines

## Naming Conventions

- **Identifiers**: Use `Snake_Case` with underscores separating words. Use mixed case for clarity (e.g., `Buffer_Size`, `Calculate_Total`).
- **Packages**: Use nouns or noun phrases (e.g., `Data_Structures`, `Network_IO`).
- **Subprograms**: Use verbs for procedures (e.g., `Process_Data`) and nouns for functions (e.g., `Get_Length`).
- **Types**: Often suffixed with `_Type` or `_Record` (e.g., `User_Id_Type`, `Config_Record`).

## Formatting

- **Indentation**: Use 3 spaces per indentation level (traditional Ada style) or 4 spaces (modern preference). Be consistent.
- **Line Length**: Limit to 80-120 characters.
- **Reserved Words**: Write in lowercase (e.g., `begin`, `end`, `if`, `then`).
- **Comments**: Use `--` followed by a space. Use block comments for package/subprogram headers.

## Declarations

- **Explicit Typing**: Avoid `subtype` unless there's a clear constraint.
- **Range Constraints**: Use ranges for numeric types whenever possible (e.g., `type Day_Type is new Integer range 1 .. 31`).
- **Named Notation**: Prefer named association in subprogram calls for clarity (e.g., `Process(Data => My_Buffer, Speed => Fast)`).

## Structure

- **Separate Specification and Body**: Keep `.ads` (specification) and `.adb` (body) files separate.
- **Minimal `with` clauses**: Only `with` what is strictly necessary in the specification. Use `with` in the body if possible.
- **Private Parts**: Use `private` parts in packages to hide implementation details.
