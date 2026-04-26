# SysScanner.Api
A lightweight, high-performance Web API for static analysis of Windows Portable Executable (PE) files. Built with **.NET 8** using a manual binary parsing approach.

## 🚀 Overview
Most developers use high-level libraries like `PeNet` or `System.Reflection.Metadata` to read file headers. I built this project to go a level deeper. **InsightX-PE-Scanner** parses the binary structure of an `.exe` or `.dll` manually using `BinaryReader`, calculating offsets to map out the file's "DNA".

This is a research-oriented project aimed at understanding how Windows loaders see executable files before they are mapped into memory.

## 🛠 Key Features
* **Manual x64 Parsing:** Direct byte-level access to DOS and NT headers. No heavy external dependencies.
* **High Performance:** Uses `Stream`-based processing to read only the necessary headers, making it efficient even for files over 500MB.
* **Detailed Metadata Extraction:**
    * Machine architecture (x64/x86).
    * Compilation timestamps.
    * Section table analysis (Virtual size, Raw data, Permissions).
    * Data Directory mapping (Imports, Resources, Exceptions, etc.).
* **Modern Web Stack:** Built as a Minimal API with Swagger UI for easy testing.

## 🧠 Technical Highlights
* **Custom Binary Logic:** Implemented manual offset jumps (e.g., jumping from EntryPoint to `NumberOfRvaAndSizes`) based on the PE32+ specification.
* **Memory Efficiency:** The scanner doesn't load the whole file into RAM. It reads just enough to extract the structural metadata.
* **Security Focused:** Designed as a base for future malware detection features (entropy calculation and hook detection).

## 📊 Sample Output
The API returns a clean JSON structure representing the file layout:
```json
{
  "machine": "x64",
  "sectionsCount": 8,
  "entryPoint": 6576,
  "sections": [
    { "name": ".text", "isExecutable": true, "isReadable": true, "isWritable": false },
    ...
  ]
}
```


<img width="1935" height="1065" alt="image" src="https://github.com/user-attachments/assets/d423c5ee-8da1-40c0-a6e5-559568673a08" />


## 🛠 Setup & Run
1.  Clone the repo.
2.  Install .NET 8 SDK.
3.  Run the command:
    ```bash
    dotnet run --project SysScanner.Api
    ```
4.  Open `http://localhost:5086/swagger` in your browser.
