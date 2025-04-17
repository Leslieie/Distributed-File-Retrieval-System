#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <cjson/cJSON.h>
#include <time.h>
#include <sys/stat.h>
#include <dirent.h>
#include <openssl/sha.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <signal.h>
#include <pthread.h>

#define MULTICAST_GROUP "224.0.0.1"
#define BUFFER_SIZE 16384
#define MAX_FILES 100
#define CHUNK_SIZE (500 * 1024)  
#define SHA256_STR_LENGTH 65
#define MAX_CHUNKS 100
#define DOWNLOAD_DIR "DOWNLOADS"
#define CHUNK_DIR "CHUNKS"
#define DOWNLOAD_TIMEOUT 5  // Seconds
#define RETRY_COUNT 3

// Add a new global variable to store the client's unique file directory
char client_file_dir[PATH_MAX];

// Structure to store client information
typedef struct {
    char ip[46];
    int port;
} ClientInfo;

// Structure to store chunk metadata
typedef struct {
    int index;
    char hash[SHA256_STR_LENGTH];
    int num_clients;
    ClientInfo clients[10];
} ChunkInfo;

// Structure to store file metadata
typedef struct {
    char filename[100];
    size_t fileSize;
    char fullFileHash[SHA256_STR_LENGTH];
    int numberOfChunks;
    ChunkInfo chunks[MAX_CHUNKS];
} FileInfo;

// Global array to store received file info
FileInfo files[MAX_FILES];
int file_count = 0;

// Global variables for chunk serving
char chunk_dir[PATH_MAX];
int service_port;
int service_sockfd = -1;
volatile sig_atomic_t server_running = 1;

// Function to compute SHA-256 hash of data
void compute_sha256(const unsigned char *data, size_t len, char *hash_str) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, data, len);
    SHA256_Final(hash, &sha256);

    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(hash_str + (i * 2), "%02x", hash[i]);
    }
    hash_str[64] = 0;
}

// Function to compute SHA-256 hash of file data
void compute_file_hash(const char *filepath, char *hash_str) {
    FILE *file = fopen(filepath, "rb");
    if (!file) {
        perror("Error opening file for hashing");
        strcpy(hash_str, "unknown");
        return;
    }

    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    
    unsigned char buffer[8192];
    size_t bytes_read;
    
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        SHA256_Update(&sha256, buffer, bytes_read);
    }
    
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_Final(hash, &sha256);
    
    fclose(file);
    
    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(hash_str + (i * 2), "%02x", hash[i]);
    }
    hash_str[64] = 0;
}

// Function to get file size
size_t get_file_size(const char *filepath) {
    struct stat st;
    if (stat(filepath, &st) != 0) {
        perror("Error getting file size");
        return 0;
    }
    return st.st_size;
}

// Function to create directory if it doesn't exist
void ensure_directory_exists(const char *dir) {
    struct stat st = {0};
    if (stat(dir, &st) == -1) {
        if (mkdir(dir, 0700) == -1) {
            perror("Failed to create directory");
            exit(EXIT_FAILURE);
        }
        printf("Created directory: %s\n", dir);
    }
}

// Function to send a multicast query
void send_query(int sockfd, struct sockaddr_in *multicast_addr) {
    cJSON *json = cJSON_CreateObject();
    cJSON_AddStringToObject(json, "requestType", "query");
    
    char *json_str = cJSON_Print(json);
    if (sendto(sockfd, json_str, strlen(json_str), 0,
              (struct sockaddr *)multicast_addr, sizeof(*multicast_addr)) < 0) {
        perror("Query send failed");
    } else {
        printf("Query sent to multicast group.\n");
    }
    
    free(json_str);
    cJSON_Delete(json);
}

// Function to announce a file to the server (renamed to upload_file for clarity)
void upload_file(int sockfd, struct sockaddr_in *multicast_addr, const char *filepath) {
    // Get the filename from the path
    const char *filename = strrchr(filepath, '/');
    if (filename) {
        filename++;  
    } else {
        filename = filepath;  
    }
    
    // Skip hidden files  
    if (filename[0] == '.') {
        return;
    }
    
    // Get file size
    size_t fileSize = get_file_size(filepath);
    if (fileSize == 0) {
        printf("Skipping empty or inaccessible file: %s\n", filepath);
        return;
    }
    
    // Open file
    FILE *file = fopen(filepath, "rb");
    if (!file) {
        perror("Error opening file");
        return;
    }
    
    // Calculate number of chunks
    int numberOfChunks = (fileSize + CHUNK_SIZE - 1) / CHUNK_SIZE;
    
    // Create JSON object
    cJSON *json = cJSON_CreateObject();
    cJSON *chunk_hashes = cJSON_CreateArray();
    
    // Add basic file information
    cJSON_AddStringToObject(json, "requestType", "upload");
    cJSON_AddStringToObject(json, "filename", filename);
    cJSON_AddNumberToObject(json, "fileSize", (int)fileSize);
    cJSON_AddNumberToObject(json, "numberOfChunks", numberOfChunks);
    
    // Add IP info for this client
    cJSON *ipinfo_array = cJSON_CreateArray();
    cJSON *client_info = cJSON_CreateObject();
    char my_ip[INET_ADDRSTRLEN];
    struct sockaddr_in local_addr;
    socklen_t addr_len = sizeof(local_addr);
    
    // Get local IP address (this is a best effort)
    getsockname(sockfd, (struct sockaddr*)&local_addr, &addr_len);
    inet_ntop(AF_INET, &local_addr.sin_addr, my_ip, INET_ADDRSTRLEN);
    
    // If we got 0.0.0.0, try a different approach
    if (strcmp(my_ip, "0.0.0.0") == 0) {
        strcpy(my_ip, "127.0.0.1"); // Default to localhost
    }
    
    cJSON_AddStringToObject(client_info, "IP", my_ip);
    cJSON_AddNumberToObject(client_info, "Port", service_port);
    cJSON_AddItemToArray(ipinfo_array, client_info);
    cJSON_AddItemToObject(json, "IPInfo", ipinfo_array);
    
    // Buffer for file chunks and hash computation
    unsigned char *buffer = malloc(CHUNK_SIZE);
    if (!buffer) {
        perror("Memory allocation failed");
        fclose(file);
        cJSON_Delete(json);
        return;
    }
    
    char hash_str[SHA256_STR_LENGTH];
    SHA256_CTX full_file_ctx;
    SHA256_Init(&full_file_ctx);
    
    // Process each chunk
    for (int i = 0; i < numberOfChunks; i++) {
        size_t bytes_read = fread(buffer, 1, CHUNK_SIZE, file);
        
        // Compute chunk hash
        compute_sha256(buffer, bytes_read, hash_str);
        
        // Create chunk object
        cJSON *chunk_obj = cJSON_CreateObject();
        cJSON_AddStringToObject(chunk_obj, "chunkName", hash_str);
        cJSON_AddNumberToObject(chunk_obj, "chunkSize", (int)bytes_read);
        cJSON_AddItemToArray(chunk_hashes, chunk_obj);
        
        // Save chunk to file
        char chunk_path[PATH_MAX];
        snprintf(chunk_path, PATH_MAX, "%s/%s", chunk_dir, hash_str);
        FILE *chunk_file = fopen(chunk_path, "wb");
        if (chunk_file) {
            fwrite(buffer, 1, bytes_read, chunk_file);
            fclose(chunk_file);
        } else {
            perror("Error saving chunk");
        }
        
        // Update full file hash
        SHA256_Update(&full_file_ctx, buffer, bytes_read);
    }
    
    // Compute full file hash
    unsigned char full_file_hash[SHA256_DIGEST_LENGTH];
    SHA256_Final(full_file_hash, &full_file_ctx);
    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(hash_str + (i * 2), "%02x", full_file_hash[i]);
    }
    hash_str[64] = 0;
    
    // Add hashes to JSON
    cJSON_AddItemToObject(json, "chunk_hashes", chunk_hashes);
    cJSON_AddStringToObject(json, "fullFileHash", hash_str);
    
    // Convert JSON to string
    char *json_str = cJSON_Print(json);
    printf("Uploading: %s\n", json_str);
    
    // Send to server
    if (sendto(sockfd, json_str, strlen(json_str), 0,
              (struct sockaddr *)multicast_addr, sizeof(*multicast_addr)) < 0) {
        perror("Send failed");
    }
    
    // Save a copy of the file to the client's unique directory
    char client_file_path[PATH_MAX];
    snprintf(client_file_path, PATH_MAX, "%s/%s", client_file_dir, filename);
    
    // Create a copy of the file
    FILE *src = fopen(filepath, "rb");
    FILE *dst = fopen(client_file_path, "wb");
    
    if (src && dst) {
        char buffer[8192];
        size_t bytes;
        
        while ((bytes = fread(buffer, 1, sizeof(buffer), src)) > 0) {
            fwrite(buffer, 1, bytes, dst);
        }
        
        fclose(dst);
        printf("Saved a copy to: %s\n", client_file_path);
    } else {
        if (!src) perror("Error opening source file");
        if (!dst) perror("Error opening destination file");
    }
    
    if (src) fclose(src);
    
    // Clean up
    free(buffer);
    free(json_str);
    cJSON_Delete(json);
    fclose(file);
    
    printf("File %s uploaded with %d chunks.\n", filename, numberOfChunks);
}

// Function to process a directory and upload all files
void process_directory(const char *dirpath, int sockfd, struct sockaddr_in *multicast_addr) {
    DIR *dir = opendir(dirpath);
    if (!dir) {
        perror("Error opening directory");
        return;
    }
    
    int file_count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        // Skip . and ..
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        
        // Construct full path
        char fullpath[PATH_MAX];
        snprintf(fullpath, PATH_MAX, "%s/%s", dirpath, entry->d_name);
        
        struct stat st;
        if (stat(fullpath, &st) == 0 && S_ISREG(st.st_mode)) {
            file_count++;
            upload_file(sockfd, multicast_addr, fullpath);
        }
    }
    
    closedir(dir);
    printf("Successfully uploaded %d files to servers.\n", file_count);
}

// Function to broadcast files to servers
void broadcast_files(int sockfd, struct sockaddr_in *multicast_addr) {
    char path[PATH_MAX];
    printf("Please enter a file or path: ");
    if (fgets(path, PATH_MAX, stdin) == NULL) {
        return;
    }
    
    // Remove trailing newline
    path[strcspn(path, "\n")] = 0;
    
    struct stat st;
    if (stat(path, &st) != 0) {
        printf("Cannot access %s: %s\n", path, strerror(errno));
        return;
    }
    
    if (S_ISDIR(st.st_mode)) {
        // Count files first
        DIR *dir = opendir(path);
        if (!dir) {
            perror("Error opening directory");
            return;
        }
        
        int count = 0;
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL) {
            if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
                char fullpath[PATH_MAX];
                snprintf(fullpath, PATH_MAX, "%s/%s", path, entry->d_name);
                
                struct stat file_st;
                if (stat(fullpath, &file_st) == 0 && S_ISREG(file_st.st_mode)) {
                    count++;
                }
            }
        }
        closedir(dir);
        
        printf("Sending %d files to server...\n", count);
        process_directory(path, sockfd, multicast_addr);
    } else if (S_ISREG(st.st_mode)) {
        printf("Sending 1 file to server...\n");
        upload_file(sockfd, multicast_addr, path);
        printf("Successfully uploaded file to servers.\n");
    } else {
        printf("%s is not a regular file or directory\n", path);
    }
}

// Function to process server's query response
void process_query_response(const char *json_str) {
    printf("Processing response: %s\n", json_str);
    
    cJSON *json = cJSON_Parse(json_str);
    if (json == NULL) {
        const char *error_ptr = cJSON_GetErrorPtr();
        if (error_ptr != NULL) {
            fprintf(stderr, "Error parsing JSON: %s\n", error_ptr);
        }
        return;
    }

    // Verify it's a query response
    cJSON *requestType = cJSON_GetObjectItem(json, "requestType");
    if (!requestType || !requestType->valuestring || 
        strcmp(requestType->valuestring, "queryResponse") != 0) {
        printf("Not a query response or missing requestType field\n");
        cJSON_Delete(json);
        return;
    }

    // Process file array
    cJSON *files_array = cJSON_GetObjectItem(json, "files");
    if (!files_array || !cJSON_IsArray(files_array)) {
        printf("No files array in response\n");
        cJSON_Delete(json);
        return;
    }
    
    // Print array details for debugging
    printf("Files array size: %d\n", cJSON_GetArraySize(files_array));
    
    if (files_array && cJSON_IsArray(files_array)) {
        cJSON *file_obj;
        cJSON_ArrayForEach(file_obj, files_array) {
            if (file_count >= MAX_FILES) {
                printf("Warning: Maximum file limit reached. Some files may not be displayed.\n");
                break;
            }

            cJSON *filename = cJSON_GetObjectItem(file_obj, "filename");
            cJSON *fileSize = cJSON_GetObjectItem(file_obj, "fileSize");
            cJSON *fullFileHash = cJSON_GetObjectItem(file_obj, "fullFileHash");
            cJSON *numberOfChunks = cJSON_GetObjectItem(file_obj, "numberOfChunks");
            cJSON *numberOfPeers = cJSON_GetObjectItem(file_obj, "numberOfPeers");
            cJSON *chunk_hashes = cJSON_GetObjectItem(file_obj, "chunk_hashes");
            cJSON *ipInfo = cJSON_GetObjectItem(file_obj, "IPInfo");

            if (!filename || !filename->valuestring) {
                printf("File missing filename\n");
                continue;
            }
            
            if (!fileSize) {
                printf("File missing fileSize\n");
                continue;
            }
            
            if (!fullFileHash || !fullFileHash->valuestring) {
                printf("File missing fullFileHash\n");
                continue;
            }
            
            if (!numberOfChunks) {
                printf("File missing numberOfChunks\n");
                continue;
            }
            
            if (!chunk_hashes || !cJSON_IsArray(chunk_hashes)) {
                printf("File missing chunk_hashes array\n");
                continue;
            }
            
            if (!ipInfo || !cJSON_IsArray(ipInfo)) {
                printf("File missing IPInfo array\n");
                continue;
            }
            
            printf("Processing file: %s, size: %d, hash: %.10s..., chunks: %d, peers: %d\n", 
                  filename->valuestring, 
                  fileSize->valueint,
                  fullFileHash->valuestring,
                  numberOfChunks->valueint,
                  numberOfPeers ? numberOfPeers->valueint : 0);

            // Save file information
            strncpy(files[file_count].filename, filename->valuestring, 
                    sizeof(files[file_count].filename)-1);
            files[file_count].filename[sizeof(files[file_count].filename)-1] = '\0';
            files[file_count].fileSize = fileSize->valueint;
            strncpy(files[file_count].fullFileHash, fullFileHash->valuestring, 
                    sizeof(files[file_count].fullFileHash)-1);
            files[file_count].fullFileHash[sizeof(files[file_count].fullFileHash)-1] = '\0';
            files[file_count].numberOfChunks = numberOfChunks->valueint;
            
            // Process chunks
            int chunk_count = 0;
            cJSON *chunk_obj;
            cJSON_ArrayForEach(chunk_obj, chunk_hashes) {
                if (chunk_count >= MAX_CHUNKS) {
                    printf("Warning: Maximum chunk limit reached for file %s\n", 
                           filename->valuestring);
                    break;
                }
                
                cJSON *chunkName = cJSON_GetObjectItem(chunk_obj, "chunkName");
                cJSON *chunkSize = cJSON_GetObjectItem(chunk_obj, "chunkSize");
                
                if (!chunkName || !chunkName->valuestring) {
                    printf("Chunk missing chunkName\n");
                    continue;
                }
                
                // Save chunk information
                files[file_count].chunks[chunk_count].index = chunk_count;  // Use array index as chunk index
                strncpy(files[file_count].chunks[chunk_count].hash, chunkName->valuestring, 
                        sizeof(files[file_count].chunks[chunk_count].hash)-1);
                files[file_count].chunks[chunk_count].hash[sizeof(files[file_count].chunks[chunk_count].hash)-1] = '\0';
                
                chunk_count++;
            }
            
            // Process clients/peers
            cJSON *peer_obj;
            cJSON_ArrayForEach(peer_obj, ipInfo) {
                cJSON *ip = cJSON_GetObjectItem(peer_obj, "IP");
                cJSON *port = cJSON_GetObjectItem(peer_obj, "Port");
                
                if (!ip || !ip->valuestring || !port) {
                    printf("Peer missing required fields\n");
                    continue;
                }
                
                // Add this peer to all chunks
                for (int i = 0; i < chunk_count; i++) {
                    if (files[file_count].chunks[i].num_clients >= 10) {
                        continue;  // Skip if already at max clients
                    }
                    
                    int client_idx = files[file_count].chunks[i].num_clients;
                    strncpy(files[file_count].chunks[i].clients[client_idx].ip, 
                            ip->valuestring, sizeof(files[file_count].chunks[i].clients[client_idx].ip)-1);
                    files[file_count].chunks[i].clients[client_idx].ip[sizeof(files[file_count].chunks[i].clients[client_idx].ip)-1] = '\0';
                    files[file_count].chunks[i].clients[client_idx].port = port->valueint;
                    
                    files[file_count].chunks[i].num_clients++;
                }
            }
            
            file_count++;
        }
    }

    cJSON_Delete(json);
}

// Function to display files in a formatted table
void display_files() {
    if (file_count == 0) {
        printf("\nNo files available from any server.\n");
        return;
    }

    printf("\nFiles Available Across Servers:\n");
    printf("-------------------------------------------\n");
    printf("Choice | File Name          | Size     | Source          | Chunks\n");
    printf("-------------------------------------------\n");
    
    char my_ip[INET_ADDRSTRLEN];
    struct sockaddr_in local_addr;
    socklen_t addr_len = sizeof(local_addr);
    getsockname(service_sockfd, (struct sockaddr*)&local_addr, &addr_len);
    inet_ntop(AF_INET, &local_addr.sin_addr, my_ip, INET_ADDRSTRLEN);
    
    // If we got 0.0.0.0, try a different approach
    if (strcmp(my_ip, "0.0.0.0") == 0) {
        strcpy(my_ip, "127.0.0.1"); // Default to localhost
    }
    
    for (int i = 0; i < file_count; i++) {
        // Determine if this file belongs to this client (uploaded by this client)
        int is_own_file = 0;
        
        // Check CHUNKS directory for all file chunks
        int all_chunks_local = 1;
        for (int j = 0; j < files[i].numberOfChunks && all_chunks_local; j++) {
            char chunk_path[PATH_MAX];
            snprintf(chunk_path, PATH_MAX, "%s/%s", chunk_dir, files[i].chunks[j].hash);
            if (access(chunk_path, F_OK) != 0) {
                all_chunks_local = 0;  // At least one chunk is missing
            }
        }
        
        // Check unique client directory for file
        char original_file_path[PATH_MAX];
        snprintf(original_file_path, PATH_MAX, "%s/%s", client_file_dir, files[i].filename);
        int file_exists_in_client_dir = (access(original_file_path, F_OK) == 0);
        
        // If we have all chunks or the file is in our directory, it's our file
        if (all_chunks_local || file_exists_in_client_dir) {
            is_own_file = 1;
        }
        
        // Check if file has local client IP in any of its chunks
        for (int j = 0; j < files[i].numberOfChunks && !is_own_file; j++) {
            for (int k = 0; k < files[i].chunks[j].num_clients; k++) {
                if (strcmp(files[i].chunks[j].clients[k].ip, my_ip) == 0 && 
                    files[i].chunks[j].clients[k].port == service_port) {
                    is_own_file = 1;
                    break;
                }
            }
            if (is_own_file) break;
        }
        
        // Source label based on file ownership
        const char *source = is_own_file ? "YOUR FILE" : "Other Client";
        
        printf("%-6d | %-18s | %-8zu | %-15s | %d\n", 
               i + 1, 
               files[i].filename, 
               files[i].fileSize, 
               source,
               files[i].numberOfChunks);
    }
    printf("-------------------------------------------\n");
}

// Function to display full file details when selected
void display_file_details(int choice) {
    if (choice < 1 || choice > file_count) {
        printf("Invalid choice. Please select a number between 1 and %d.\n", file_count);
        return;
    }

    FileInfo *file = &files[choice - 1];
    
    printf("\n===== File Details =====\n");
    printf("Filename: %s\n", file->filename);
    printf("File Size: %zu bytes\n", file->fileSize);
    printf("Full File Hash: %s\n", file->fullFileHash);
    printf("Number of Chunks: %d\n", file->numberOfChunks);
    
    printf("\nChunks:\n");
    printf("  Index | Hash                | Available From\n");
    printf("  ---------------------------------------------\n");
    
    for (int i = 0; i < file->numberOfChunks; i++) {
        ChunkInfo *chunk = &file->chunks[i];
        printf("  %-5d | %.12s... | %d client(s)\n", 
               chunk->index, chunk->hash, chunk->num_clients);
        
        for (int j = 0; j < chunk->num_clients; j++) {
            printf("         | %s:%d\n", 
                   chunk->clients[j].ip, chunk->clients[j].port);
        }
    }
    
    printf("========================\n\n");
}

// Function to clear previous query results
void clear_results() {
    file_count = 0;
    memset(files, 0, sizeof(files));
}

// Function to request a specific chunk from a client
int request_chunk(const char *ip, int port, const char *hash, unsigned char *buffer, size_t *bytes_read) {
    int sockfd;
    struct sockaddr_in client_addr;
    
    // Create socket
    if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("Socket creation failed");
        return -1;
    }
    
    // Set timeout
    struct timeval tv;
    tv.tv_sec = DOWNLOAD_TIMEOUT;
    tv.tv_usec = 0;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    
    // Configure client address
    memset(&client_addr, 0, sizeof(client_addr));
    client_addr.sin_family = AF_INET;
    client_addr.sin_addr.s_addr = inet_addr(ip);
    client_addr.sin_port = htons(port);
    
    // Connect to client
    if (connect(sockfd, (struct sockaddr *)&client_addr, sizeof(client_addr)) < 0) {
        perror("Connection failed");
        close(sockfd);
        return -1;
    }
    
    // Create JSON request
    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "requestType", "getChunk");
    cJSON_AddStringToObject(request, "chunkName", hash);
    
    char *request_str = cJSON_Print(request);
    printf("Requesting chunk: %s\n", request_str);
    
    // Send request
    if (send(sockfd, request_str, strlen(request_str), 0) < 0) {
        perror("Send failed");
        free(request_str);
        cJSON_Delete(request);
        close(sockfd);
        return -1;
    }
    
    free(request_str);
    cJSON_Delete(request);
    
    // Receive chunk data (not JSON, binary data directly)
    ssize_t total_received = 0;
    ssize_t n;
    
    while ((n = recv(sockfd, buffer + total_received, CHUNK_SIZE - total_received, 0)) > 0) {
        total_received += n;
        
        if (total_received >= CHUNK_SIZE) {
            printf("Warning: Received data exceeds chunk size limit\n");
            break;
        }
    }
    
    close(sockfd);
    
    if (total_received <= 0) {
        perror("No data received");
        return -1;
    }
    
    *bytes_read = total_received;
    printf("Received %zu bytes of chunk data\n", total_received);
    
    // Verify the hash
    char computed_hash[SHA256_STR_LENGTH];
    compute_sha256(buffer, total_received, computed_hash);
    
    if (strcmp(computed_hash, hash) != 0) {
        printf("Error: Hash verification failed for chunk %s\n", hash);
        printf("Expected: %s\n", hash);
        printf("Received: %s\n", computed_hash);
        return -2;  // Hash verification failed
    }
    
    return 0;  // Success
}

// Function to download a file
int download_file(int choice) {
    if (choice < 1 || choice > file_count) {
        printf("Invalid choice. Please select a number between 1 and %d.\n", file_count);
        return -1;
    }

    FileInfo *file = &files[choice - 1];
    printf("Downloading file: %s\n", file->filename);
    
    // Get our IP address for comparison
    char my_ip[INET_ADDRSTRLEN];
    struct sockaddr_in local_addr;
    socklen_t addr_len = sizeof(local_addr);
    getsockname(service_sockfd, (struct sockaddr*)&local_addr, &addr_len);
    inet_ntop(AF_INET, &local_addr.sin_addr, my_ip, INET_ADDRSTRLEN);
    
    // If we got 0.0.0.0, try a different approach
    if (strcmp(my_ip, "0.0.0.0") == 0) {
        strcpy(my_ip, "127.0.0.1"); // Default to localhost
    }
    
    // Check if any chunk has our IP as source (this means WE uploaded this exact file)
    int our_ip_in_chunks = 0;
    for (int i = 0; i < file->numberOfChunks && !our_ip_in_chunks; i++) {
        for (int j = 0; j < file->chunks[i].num_clients; j++) {
            if (strcmp(file->chunks[i].clients[j].ip, my_ip) == 0 && 
                file->chunks[i].clients[j].port == service_port) {
                our_ip_in_chunks = 1;
                break;
            }
        }
    }
    
    // Check if this exact file (by hash) exists in our directory
    char original_file_path[PATH_MAX];
    snprintf(original_file_path, PATH_MAX, "%s/%s", client_file_dir, file->filename);
    int same_file_exists = 0;
    
    if (access(original_file_path, F_OK) == 0) {
        // File with same name exists, check if hash matches
        char existing_file_hash[SHA256_STR_LENGTH];
        compute_file_hash(original_file_path, existing_file_hash);
        
        if (strcmp(existing_file_hash, file->fullFileHash) == 0) {
            same_file_exists = 1;
            printf("File with identical hash already exists in your directory.\n");
        } else {
            printf("File with same name but different hash exists. Will download with modified name.\n");
        }
    }
    
    // Only prevent download if this is a file uploaded or the exact same file already exists
    if (our_ip_in_chunks) {
        printf("Error: Cannot download the file, as it appears to be one you uploaded.\n");
        printf("According to the lab requirements, a client cannot download its own files.\n");
        return -1;
    }
    
    // If same file exists, ask if user wants to download again
    if (same_file_exists) {
        printf("File already exists in client directory with identical hash: %s\n", original_file_path);
        printf("Do you want to download it again? (y/n): ");
        char answer;
        scanf(" %c", &answer);
        while (getchar() != '\n'); // Clear input buffer
        
        if (answer != 'y' && answer != 'Y') {
            printf("Download canceled.\n");
            return -1;
        }
    }
    
    // Create a modified file path if file with same name but different hash exists
    char target_file_path[PATH_MAX];
    if (access(original_file_path, F_OK) == 0 && !same_file_exists) {
        // File exists but with different hash, use a modified name
        char *dot = strrchr(file->filename, '.');
        if (dot) {
            // Insert timestamp before extension
            char basename[100];
            size_t basename_len = dot - file->filename;
            strncpy(basename, file->filename, basename_len);
            basename[basename_len] = '\0';
            
            snprintf(target_file_path, PATH_MAX, "%s/%s_downloaded_%ld%s", 
                    client_file_dir, basename, time(NULL), dot);
        } else {
            // No extension, just append timestamp
            snprintf(target_file_path, PATH_MAX, "%s/%s_downloaded_%ld", 
                    client_file_dir, file->filename, time(NULL));
        }
    } else {
        // No file exists or same file exists and user wants to overwrite
        strcpy(target_file_path, original_file_path);
    }
    
    // Create temporary directory for chunks
    char temp_dir[PATH_MAX];
    sprintf(temp_dir, "%s/temp_%ld", DOWNLOAD_DIR, time(NULL));
    ensure_directory_exists(DOWNLOAD_DIR);  // Ensure the DOWNLOAD_DIR exists for temp files
    ensure_directory_exists(temp_dir);
    
    // Download all chunks
    int failed_chunks = 0;
    
    for (int i = 0; i < file->numberOfChunks; i++) {
        ChunkInfo *chunk = &file->chunks[i];
        printf("Downloading chunk %d/%d (hash: %.10s...)\n", 
               i + 1, file->numberOfChunks, chunk->hash);
        
        // Try each client until success
        int chunk_downloaded = 0;
        
        for (int j = 0; j < chunk->num_clients && !chunk_downloaded; j++) {
            ClientInfo *client = &chunk->clients[j];
            printf("  Trying client %s:%d\n", client->ip, client->port);
            
            // Check if we already have this chunk
            char chunk_path[PATH_MAX];
            snprintf(chunk_path, PATH_MAX, "%s/%s", chunk_dir, chunk->hash);
            
            if (access(chunk_path, F_OK) == 0) {
                printf("  Chunk already exists locally, validating...\n");
                
                // Validate existing chunk
                char computed_hash[SHA256_STR_LENGTH];
                compute_file_hash(chunk_path, computed_hash);
                
                if (strcmp(computed_hash, chunk->hash) == 0) {
                    printf("  Local chunk is valid.\n");
                    chunk_downloaded = 1;
                    continue;
                } else {
                    printf("  Local chunk is invalid. Downloading from client...\n");
                }
            }
            
            // Allocate buffer for chunk
            unsigned char *buffer = malloc(CHUNK_SIZE);
            if (!buffer) {
                perror("Memory allocation failed");
                return -1;
            }
            
            // Try to download the chunk
            size_t bytes_read;
            int retry_count = 0;
            int result = -1;
            
            while (retry_count < RETRY_COUNT && result != 0) {
                result = request_chunk(client->ip, client->port, chunk->hash, buffer, &bytes_read);
                
                if (result == 0) {
                    // Successfully downloaded chunk
                    printf("  Successfully downloaded chunk from %s:%d (%zu bytes)\n", 
                           client->ip, client->port, bytes_read);
                    
                    // Save chunk to file
                    FILE *chunk_file = fopen(chunk_path, "wb");
                    if (chunk_file) {
                        fwrite(buffer, 1, bytes_read, chunk_file);
                        fclose(chunk_file);
                        chunk_downloaded = 1;
                    } else {
                        perror("Error saving chunk");
                    }
                } else if (result == -2) {
                    // Hash verification failed, no need to retry
                    printf("  Hash verification failed for chunk from %s:%d\n", 
                           client->ip, client->port);
                    break;
                } else {
                    // Download failed, retry
                    printf("  Download failed, retry %d/%d\n", retry_count + 1, RETRY_COUNT);
                    retry_count++;
                }
            }
            
            free(buffer);
        }
        
        if (!chunk_downloaded) {
            printf("Failed to download chunk %d (hash: %.10s...)\n", 
                   i + 1, chunk->hash);
            failed_chunks++;
        }
    }
    
    if (failed_chunks > 0) {
        printf("Error: Failed to download %d chunk(s). File download incomplete.\n", failed_chunks);
        return -1;
    }
    
    // All chunks downloaded, reconstruct the file
    printf("All chunks downloaded. Reconstructing file...\n");
    
    // Save to client file directory with appropriate filename
    FILE *output_file = fopen(target_file_path, "wb");
    if (!output_file) {
        perror("Error creating output file");
        return -1;
    }
    
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    
    // Combine chunks in the correct order
    for (int i = 0; i < file->numberOfChunks; i++) {
        ChunkInfo *chunk = &file->chunks[i];
        char chunk_path[PATH_MAX];
        snprintf(chunk_path, PATH_MAX, "%s/%s", chunk_dir, chunk->hash);
        
        FILE *chunk_file = fopen(chunk_path, "rb");
        if (!chunk_file) {
            perror("Error opening chunk file");
            fclose(output_file);
            return -1;
        }
        
        unsigned char buffer[8192];
        size_t bytes_read;
        
        while ((bytes_read = fread(buffer, 1, sizeof(buffer), chunk_file)) > 0) {
            fwrite(buffer, 1, bytes_read, output_file);
            SHA256_Update(&sha256, buffer, bytes_read);
        }
        
        fclose(chunk_file);
    }
    
    fclose(output_file);
    
    // Verify the full file hash
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_Final(hash, &sha256);
    
    char computed_hash[SHA256_STR_LENGTH];
    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(computed_hash + (i * 2), "%02x", hash[i]);
    }
    computed_hash[64] = 0;
    
    printf("File reconstruction complete. Verifying hash...\n");
    printf("Expected hash: %s\n", file->fullFileHash);
    printf("Computed hash: %s\n", computed_hash);
    
    if (strcmp(computed_hash, file->fullFileHash) != 0) {
        printf("Error: Hash verification failed for file %s\n", file->filename);
        return -1;
    }
    
    printf("File hash verification successful.\n");
    printf("File downloaded to: %s\n", target_file_path);
    
    return 0;
}

// Function to handle chunk requests from other clients
void *chunk_server_thread(void *arg) {
    int sockfd = *(int*)arg;
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    char buffer[BUFFER_SIZE];
    
    while (server_running) {
        // Accept a connection
        int client_sockfd = accept(sockfd, (struct sockaddr*)&client_addr, &client_len);
        if (client_sockfd < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                perror("Accept failed");
            }
            continue;
        }
        
        // Receive the request
        ssize_t recv_len = recv(client_sockfd, buffer, BUFFER_SIZE - 1, 0);
        if (recv_len <= 0) {
            close(client_sockfd);
            continue;
        }
        
        buffer[recv_len] = '\0';
        printf("Received request: %s\n", buffer);
        
        // Parse the JSON request
        cJSON *json = cJSON_Parse(buffer);
        if (!json) {
            printf("Invalid JSON request\n");
            close(client_sockfd);
            continue;
        }
        
        // Check request type
        cJSON *requestType = cJSON_GetObjectItem(json, "requestType");
        if (!requestType || !requestType->valuestring) {
            printf("Missing requestType\n");
            cJSON_Delete(json);
            close(client_sockfd);
            continue;
        }
        
        // Handle getChunk request
        if (strcmp(requestType->valuestring, "getChunk") == 0) {
            cJSON *chunkName = cJSON_GetObjectItem(json, "chunkName");
            
            if (!chunkName || !chunkName->valuestring) {
                printf("Missing chunkName\n");
                cJSON_Delete(json);
                close(client_sockfd);
                continue;
            }
            
            printf("Received request for chunk %s\n", chunkName->valuestring);
            
            // Check if we have the chunk
            char chunk_path[PATH_MAX];
            snprintf(chunk_path, PATH_MAX, "%s/%s", chunk_dir, chunkName->valuestring);
            
            if (access(chunk_path, F_OK) != 0) {
                // Chunk not found
                printf("Chunk not found: %s\n", chunk_path);
                cJSON_Delete(json);
                close(client_sockfd);
                continue;
            }
            
            // Open the chunk file
            FILE *chunk_file = fopen(chunk_path, "rb");
            if (!chunk_file) {
                perror("Error opening chunk file");
                cJSON_Delete(json);
                close(client_sockfd);
                continue;
            }
            
            // Get chunk size
            struct stat st;
            if (stat(chunk_path, &st) != 0) {
                perror("Error getting chunk size");
                fclose(chunk_file);
                cJSON_Delete(json);
                close(client_sockfd);
                continue;
            }
            
            // Send the chunk data directly (no JSON header)
            char *file_buffer = malloc(st.st_size);
            if (!file_buffer) {
                perror("Memory allocation failed");
                fclose(chunk_file);
                cJSON_Delete(json);
                close(client_sockfd);
                continue;
            }
            
            size_t bytes_read = fread(file_buffer, 1, st.st_size, chunk_file);
            if (bytes_read != st.st_size) {
                perror("Error reading chunk file");
                free(file_buffer);
                fclose(chunk_file);
                cJSON_Delete(json);
                close(client_sockfd);
                continue;
            }
            
            // Send data
            size_t bytes_sent = send(client_sockfd, file_buffer, bytes_read, 0);
            
            printf("Sent chunk %s (%zu bytes of %ld)\n", 
                   chunkName->valuestring, bytes_sent, st.st_size);
                   
            free(file_buffer);
            fclose(chunk_file);
        }
        
        cJSON_Delete(json);
        close(client_sockfd);
    }
    
    return NULL;
}

// Function to start the chunk server
int start_chunk_server(int port) {
    int sockfd;
    struct sockaddr_in server_addr;
    int retry_count = 0;
    int max_retries = 10;
    
    // Try up to max_retries different ports
    while (retry_count < max_retries) {
        // Create socket
        if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
            perror("Socket creation failed");
            return -1;
        }
        
        // Enable address reuse
        int reuse = 1;
        if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
            perror("Setting SO_REUSEADDR failed");
            close(sockfd);
            return -1;
        }
        
        // Configure server address
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
        server_addr.sin_port = htons(port);
        
        // Try to bind socket
        if (bind(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
            perror("Bind failed");
            close(sockfd);
            
            // Try a different port
            port = 50000 + (rand() % 10000);
            printf("Retrying with port %d\n", port);
            retry_count++;
            continue;
        }
        
        // Binding succeeded
        break;
    }
    
    if (retry_count >= max_retries) {
        fprintf(stderr, "Failed to bind after %d attempts\n", max_retries);
        return -1;
    }
    
    // Update the global service_port
    service_port = port;
    
    // Listen for connections
    if (listen(sockfd, 10) < 0) {
        perror("Listen failed");
        close(sockfd);
        return -1;
    }
    
    // Set socket to non-blocking
    int flags = fcntl(sockfd, F_GETFL, 0);
    if (flags < 0) {
        perror("Failed to get socket flags");
        close(sockfd);
        return -1;
    }
    
    if (fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("Failed to set socket non-blocking");
        close(sockfd);
        return -1;
    }
    
    printf("Chunk server started on port %d\n", port);
    service_sockfd = sockfd;
    
    return sockfd;
}

// Signal handler for SIGINT
void handle_sigint(int sig) {
    printf("Shutting down...\n");
    server_running = 0;
    if (service_sockfd >= 0) {
        close(service_sockfd);
    }
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <multicast_port>\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Error: Port number must be between 1 and 65535\n");
        exit(EXIT_FAILURE);
    }

    // Set up signal handler
    signal(SIGINT, handle_sigint);

    // Create directories for chunks and downloads
    ensure_directory_exists(CHUNK_DIR);
    ensure_directory_exists(DOWNLOAD_DIR);
    
    // Get absolute path for chunk directory
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        perror("Failed to get current directory");
        exit(EXIT_FAILURE);
    }
    
    snprintf(chunk_dir, PATH_MAX, "%s/%s", cwd, CHUNK_DIR);
    printf("Chunk directory: %s\n", chunk_dir);

    int sockfd;
    struct sockaddr_in multicast_addr, server_addr;
    char buffer[BUFFER_SIZE];
    fd_set readfds;
    struct timeval tv;
    int choice;
    pthread_t server_thread;
    
    // Create UDP socket for multicast
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("Socket creation failed");
        exit(EXIT_FAILURE);
    }
    
    // Configure multicast address
    memset(&multicast_addr, 0, sizeof(multicast_addr));
    multicast_addr.sin_family = AF_INET;
    multicast_addr.sin_addr.s_addr = inet_addr(MULTICAST_GROUP);
    multicast_addr.sin_port = htons(port);
    
    // Configure socket to receive responses
    struct sockaddr_in client_addr;
    memset(&client_addr, 0, sizeof(client_addr));
    client_addr.sin_family = AF_INET;
    client_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    client_addr.sin_port = htons(0);  // Let the OS choose a free port
    
    if (bind(sockfd, (struct sockaddr *)&client_addr, sizeof(client_addr)) < 0) {
        perror("Bind failed");
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    
    // Get the assigned port number
    socklen_t len = sizeof(client_addr);
    if (getsockname(sockfd, (struct sockaddr *)&client_addr, &len) < 0) {
        perror("getsockname failed");
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    
    // Start chunk server on a random port
    service_port = 50000 + (rand() % 10000);
    int server_sockfd = start_chunk_server(service_port);
    if (server_sockfd < 0) {
        fprintf(stderr, "Failed to start chunk server\n");
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    
    // Create a unique file directory for this client instance
    snprintf(client_file_dir, PATH_MAX, "%s/Client_%d", cwd, service_port);
    ensure_directory_exists(client_file_dir);
    printf("Client file directory: %s\n", client_file_dir);
    
    // Start server thread
    if (pthread_create(&server_thread, NULL, chunk_server_thread, &server_sockfd) != 0) {
        perror("Failed to create server thread");
        close(sockfd);
        close(server_sockfd);
        exit(EXIT_FAILURE);
    }
    
    printf("Distributed File Retrieval Client\n");
    printf("=================================\n");
    printf("Service port for chunk requests: %d\n", service_port);
    
    while (server_running) {
        printf("\nMenu - Choose an action:\n");
        printf("[1] View available files\n");
        printf("[2] Broadcast files to servers\n");
        printf("[3] Download a file\n");
        printf("[4] List downloaded files\n");
        printf("[5] Exit\n");
        printf("Option: ");
        
        if (scanf("%d", &choice) != 1) {
            // Clear input buffer if input wasn't an integer
            while (getchar() != '\n');
            continue;
        }
        
        // Clear input buffer
        while (getchar() != '\n');
        
        if (choice == 1) {
            clear_results();
            
            // Send query and wait for responses
            send_query(sockfd, &multicast_addr);
            
            // Set timeout for server responses (5 seconds)
            int response_count = 0;
            time_t end_time = time(NULL) + 5;
            
            printf("Waiting for server responses...\n");
            
            while (time(NULL) < end_time) {
                FD_ZERO(&readfds);
                FD_SET(sockfd, &readfds);
                
                // Set remaining timeout
                tv.tv_sec = end_time - time(NULL);
                tv.tv_usec = 0;
                
                if (tv.tv_sec <= 0) {
                    break;
                }
                
                int activity = select(sockfd + 1, &readfds, NULL, NULL, &tv);
                
                if (activity < 0) {
                    perror("Select error");
                    break;
                } else if (activity == 0) {
                    // Timeout, no more data
                    break;
                }
                
                if (FD_ISSET(sockfd, &readfds)) {
                    socklen_t server_len = sizeof(server_addr);
                    ssize_t recv_len = recvfrom(sockfd, buffer, BUFFER_SIZE - 1, 0,
                                             (struct sockaddr *)&server_addr, &server_len);
                    
                    if (recv_len < 0) {
                        perror("Message reception failed");
                        continue;
                    }
                    
                    // Ensure null termination
                    buffer[recv_len] = '\0';
                    
                    printf("Received %zd bytes from %s:%d\n", 
                           recv_len,
                           inet_ntoa(server_addr.sin_addr), 
                           ntohs(server_addr.sin_port));
                    
                    process_query_response(buffer);
                    response_count++;
                }
            }
            
            printf("Received %d server response(s).\n", response_count);
            display_files();
            
            if (file_count > 0) {
                printf("\nEnter file number to view details (0 to return to main menu): ");
                if (scanf("%d", &choice) != 1) {
                    while (getchar() != '\n');
                    continue;
                }
                
                // Clear input buffer
                while (getchar() != '\n');
                
                if (choice > 0) {
                    display_file_details(choice);
                }
            }
            
        } else if (choice == 2) {
            // Broadcast files to servers
            broadcast_files(sockfd, &multicast_addr);
            printf("Press Enter to continue...\n");
            getchar();
        } else if (choice == 3) {
            // First make sure we have the file list
            if (file_count == 0) {
                printf("No files available. Please view available files first.\n");
                continue;
            }
            
            display_files();
            
            printf("\nEnter the number of the file to download (0 to cancel): ");
            if (scanf("%d", &choice) != 1) {
                while (getchar() != '\n');
                continue;
            }
            
            // Clear input buffer
            while (getchar() != '\n');
            
            if (choice > 0) {
                download_file(choice);
            }
            
            printf("Press Enter to continue...\n");
            getchar();
        } else if (choice == 4) {
            // List downloaded files
            DIR *dir = opendir(client_file_dir);
            if (!dir) {
                perror("Error opening client file directory");
                continue;
            }
            
            printf("\nFiles in Client Directory:\n");
            printf("------------------\n");
            
            struct dirent *entry;
            int count = 0;
            while ((entry = readdir(dir)) != NULL) {
                if (entry->d_name[0] != '.' && entry->d_type == DT_REG) {
                    char path[PATH_MAX];
                    snprintf(path, PATH_MAX, "%s/%s", client_file_dir, entry->d_name);
                    
                    struct stat st;
                    if (stat(path, &st) == 0) {
                        printf("%-30s  %10ld bytes\n", entry->d_name, st.st_size);
                        count++;
                    }
                }
            }
            
            if (count == 0) {
                printf("No files have been uploaded or downloaded yet.\n");
            }
            
            printf("------------------\n");
            closedir(dir);
            
            printf("Press Enter to continue...\n");
            getchar();
        } else if (choice == 5) {
            printf("Exiting...\n");
            break;
        } else {
            printf("Invalid choice. Please try again.\n");
        }
    }
    
    // Clean up
    server_running = 0;
    close(sockfd);
    if (service_sockfd >= 0) {
        close(service_sockfd);
    }
    pthread_join(server_thread, NULL);
    
    return 0;
}