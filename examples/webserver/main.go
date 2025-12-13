// Package main demonstrates using SafePath in a web server for secure file uploads and downloads.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/victoralfred/gowritter/safepath"
	"github.com/victoralfred/gowritter/safepath/audit"
)

var (
	sp         *safepath.SafePath
	uploadDir  string
	auditLog   *audit.StructuredLogger
)

func main() {
	// Create upload directory
	var err error
	uploadDir, err = os.MkdirTemp("", "safepath-uploads-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(uploadDir)

	log.Printf("Upload directory: %s\n", uploadDir)

	// Create audit logger
	auditLogFile := filepath.Join(uploadDir, "audit.log")
	auditLog, err = audit.NewStructuredLogger(auditLogFile, &audit.Config{
		IncludeTimestamp: true,
		IncludeUserInfo:  true,
		Severity:         audit.SeverityInfo,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Create SafePath instance with security options
	sp, err = safepath.New(uploadDir,
		safepath.WithStrictMode(false),
		safepath.WithBypassDetection(true),
		safepath.WithAllowedExtensions(".txt", ".pdf", ".jpg", ".png", ".gif"),
		safepath.WithMaxPathLength(1024),
		safepath.WithAuditLogger(auditLog),
	)
	if err != nil {
		log.Fatal(err)
	}

	// Set up HTTP routes
	http.HandleFunc("/", handleIndex)
	http.HandleFunc("/upload", handleUpload)
	http.HandleFunc("/download", handleDownload)
	http.HandleFunc("/list", handleList)
	http.HandleFunc("/delete", handleDelete)

	// Start server
	port := "8080"
	log.Printf("Server starting on http://localhost:%s\n", port)
	log.Printf("Try these URLs:\n")
	log.Printf("  - http://localhost:%s/\n", port)
	log.Printf("  - http://localhost:%s/upload (POST with file)\n", port)
	log.Printf("  - http://localhost:%s/download?file=filename.txt\n", port)
	log.Printf("  - http://localhost:%s/list\n", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

// handleIndex shows a simple HTML form for testing
func handleIndex(w http.ResponseWriter, r *http.Request) {
	html := `
<!DOCTYPE html>
<html>
<head>
    <title>SafePath File Server Demo</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        .section { margin: 30px 0; padding: 20px; border: 1px solid #ddd; border-radius: 5px; }
        button { background: #007bff; color: white; padding: 10px 20px; border: none; border-radius: 5px; cursor: pointer; }
        button:hover { background: #0056b3; }
        .error { color: red; }
        .success { color: green; }
        pre { background: #f5f5f5; padding: 10px; border-radius: 5px; overflow-x: auto; }
    </style>
</head>
<body>
    <h1>🔒 SafePath Secure File Server Demo</h1>

    <div class="section">
        <h2>Upload File</h2>
        <form action="/upload" method="POST" enctype="multipart/form-data">
            <input type="file" name="file" required>
            <button type="submit">Upload</button>
        </form>
        <p>Allowed extensions: .txt, .pdf, .jpg, .png, .gif</p>
    </div>

    <div class="section">
        <h2>Download File</h2>
        <form action="/download" method="GET">
            <input type="text" name="file" placeholder="filename.txt" required>
            <button type="submit">Download</button>
        </form>
        <p>Try path traversal attacks:</p>
        <ul>
            <li><code>../../../etc/passwd</code> - Basic traversal (BLOCKED)</li>
            <li><code>%2e%2e%2f%2e%2e%2f</code> - URL encoded (BLOCKED)</li>
            <li><code>file.txt\x00.jpg</code> - Null byte (BLOCKED)</li>
        </ul>
    </div>

    <div class="section">
        <h2>List Files</h2>
        <a href="/list"><button>View Files</button></a>
    </div>

    <div class="section">
        <h2>Security Features</h2>
        <ul>
            <li>✅ Path traversal prevention</li>
            <li>✅ Bypass attempt detection</li>
            <li>✅ Extension whitelist</li>
            <li>✅ Audit logging</li>
            <li>✅ Path length limits</li>
        </ul>
    </div>
</body>
</html>`
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, html)
}

// handleUpload handles file uploads with path validation
func handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse multipart form (max 10MB)
	err := r.ParseMultipartForm(10 << 20)
	if err != nil {
		http.Error(w, "Failed to parse form", http.StatusBadRequest)
		return
	}

	// Get file from form
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "Failed to get file", http.StatusBadRequest)
		return
	}
	defer file.Close()

	// Sanitize filename and validate with SafePath
	filename := filepath.Base(header.Filename)

	log.Printf("Upload attempt: %s (original: %s)\n", filename, header.Filename)

	// Use SafePath to create the file (validates path and extension)
	outFile, err := sp.Create(filename)
	if err != nil {
		log.Printf("Upload rejected: %v\n", err)

		if errors.Is(err, safepath.ErrPathEscape) {
			http.Error(w, "Path traversal attempt detected", http.StatusForbidden)
			return
		}
		if errors.Is(err, safepath.ErrInvalidExtension) {
			http.Error(w, "File extension not allowed", http.StatusBadRequest)
			return
		}

		http.Error(w, "Upload failed", http.StatusInternalServerError)
		return
	}
	defer outFile.Close()

	// Copy file content
	written, err := io.Copy(outFile, file)
	if err != nil {
		http.Error(w, "Failed to save file", http.StatusInternalServerError)
		return
	}

	log.Printf("Upload successful: %s (%d bytes)\n", filename, written)

	// Return success response
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":  true,
		"filename": filename,
		"size":     written,
		"message":  "File uploaded successfully",
	})
}

// handleDownload handles file downloads with path validation
func handleDownload(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("file")
	if filename == "" {
		http.Error(w, "Missing file parameter", http.StatusBadRequest)
		return
	}

	log.Printf("Download attempt: %s\n", filename)

	// Read file using SafePath (validates path)
	data, err := sp.ReadFile(filename)
	if err != nil {
		log.Printf("Download rejected: %v\n", err)

		if errors.Is(err, safepath.ErrPathEscape) {
			http.Error(w, "Path traversal attempt detected", http.StatusForbidden)
			return
		}

		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	log.Printf("Download successful: %s (%d bytes)\n", filename, len(data))

	// Set headers and send file
	w.Header().Set("Content-Disposition", "attachment; filename="+filepath.Base(filename))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

// handleList lists all uploaded files
func handleList(w http.ResponseWriter, r *http.Request) {
	// List files using SafePath
	entries, err := sp.ReadDir(".")
	if err != nil {
		http.Error(w, "Failed to list files", http.StatusInternalServerError)
		return
	}

	// Build file list
	type FileInfo struct {
		Name     string    `json:"name"`
		Size     int64     `json:"size"`
		Modified time.Time `json:"modified"`
		IsDir    bool      `json:"is_dir"`
	}

	files := make([]FileInfo, 0, len(entries))
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}

		files = append(files, FileInfo{
			Name:     entry.Name(),
			Size:     info.Size(),
			Modified: info.ModTime(),
			IsDir:    entry.IsDir(),
		})
	}

	// Return JSON response
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"files": files,
		"count": len(files),
	})
}

// handleDelete handles file deletion
func handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	filename := r.URL.Query().Get("file")
	if filename == "" {
		http.Error(w, "Missing file parameter", http.StatusBadRequest)
		return
	}

	log.Printf("Delete attempt: %s\n", filename)

	// Delete file using SafePath (validates path)
	err := sp.Remove(filename)
	if err != nil {
		log.Printf("Delete rejected: %v\n", err)

		if errors.Is(err, safepath.ErrPathEscape) {
			http.Error(w, "Path traversal attempt detected", http.StatusForbidden)
			return
		}

		http.Error(w, "Failed to delete file", http.StatusInternalServerError)
		return
	}

	log.Printf("Delete successful: %s\n", filename)

	// Return success response
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "File deleted successfully",
	})
}
