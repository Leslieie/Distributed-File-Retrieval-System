#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <cjson/cJSON.h>
#include <sys/stat.h>
#include <dirent.h>
#include <openssl/sha.h>
#include <errno.h>
#include <limits.h>
#include <time.h>

#define BUFFER_SIZE 16384
#define MULTICAST_GROUP "224.0.0.1"
#define NET_ADDRSTRLEN 46
#define MAX_CLIENTS 10
#define MAX_CHUNKS_PER_FILE 100
#define CHUNK_SIZE (500 * 1024)  // 500KB chunk size

// Define PATH_MAX if not defined
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

// Structure to store client information
typedef struct ClientInfo {
    char ip[NET_ADDRSTRLEN];
    int port;
    time_t last_seen;
    struct ClientInfo *next;
} ClientInfo;

// Structure to store chunk metadata
typedef struct ChunkInfo {
    int chunk_index;
    char chunk_hash[65];
    ClientInfo *clients; // linked list of clients that have this chunk
    struct ChunkInfo *next;
} ChunkInfo;

// Structure to store file metadata
typedef struct FileInfo {
    char filename[100];
    size_t fileSize;
    char fullFileHash[65];
    int numberOfChunks;
    ChunkInfo *chunks; // linked list of chunks for this file
    struct FileInfo *next;
} FileInfo;

// Global head of linked list for file information
FileInfo *head = NULL;

// Function to add a new client to a chunk's client list
void add_client_to_chunk(ChunkInfo *chunk, const char *ip, int port) {
    // Check if client already exists in the list
    ClientInfo *current = chunk->clients;
    while (current != NULL) {
        if (strcmp(current->ip, ip) == 0 && current->port == port) {
            // Update last seen time
            current->last_seen = time(NULL);
            return;
        }
        current = current->next;
    }
    
    // Client not found, create a new entry
    ClientInfo *new_client = (ClientInfo*)malloc(sizeof(ClientInfo));
    if (!new_client) {
        perror("Memory allocation failed for client info");
        return;
    }
    
    // Initialize the new client entry
    strncpy(new_client->ip, ip, sizeof(new_client->ip)-1);
    new_client->ip[sizeof(new_client->ip)-1] = '\0';
    new_client->port = port;
    new_client->last_seen = time(NULL);
    new_client->next = NULL;
    
    // Add to the client list for this chunk
    if (chunk->clients == NULL) {
        chunk->clients = new_client;
    } else {
        current = chunk->clients;
        while (current->next != NULL) {
            current = current->next;
        }
        current->next = new_client;
    }
}

// Function to add a new chunk to a file's chunk list
ChunkInfo* add_chunk_to_file(FileInfo *file, int chunk_index, const char *hash) {
    // Check if chunk already exists in the list
    ChunkInfo *current = file->chunks;
    while (current != NULL) {
        if (current->chunk_index == chunk_index) {
            return current; // Return existing chunk
        }
        current = current->next;
    }
    
    // Chunk not found, create a new entry
    ChunkInfo *new_chunk = (ChunkInfo*)malloc(sizeof(ChunkInfo));
    if (!new_chunk) {
        perror("Memory allocation failed for chunk info");
        return NULL;
    }
    
    // Initialize the new chunk entry
    new_chunk->chunk_index = chunk_index;
    strncpy(new_chunk->chunk_hash, hash, sizeof(new_chunk->chunk_hash)-1);
    new_chunk->chunk_hash[sizeof(new_chunk->chunk_hash)-1] = '\0';
    new_chunk->clients = NULL;
    new_chunk->next = NULL;
    
    // Add to the chunk list for this file
    if (file->chunks == NULL) {
        file->chunks = new_chunk;
    } else {
        current = file->chunks;
        while (current->next != NULL) {
            current = current->next;
        }
        current->next = new_chunk;
    }
    
    return new_chunk;
}

// Function to add a new file to the linked list or update existing one
FileInfo* add_or_update_file(const char *filename, size_t fileSize, const char *hash, int numberOfChunks) {
    // First check if file already exists
    FileInfo *current = head;
    while (current != NULL) {
        if (strcmp(current->filename, filename) == 0) {
            // Update file info if needed
            current->fileSize = fileSize;
            strncpy(current->fullFileHash, hash, sizeof(current->fullFileHash)-1);
            current->fullFileHash[sizeof(current->fullFileHash)-1] = '\0';
            current->numberOfChunks = numberOfChunks;
            return current;
        }
        current = current->next;
    }

    // Create new file entry
    FileInfo *new_file = (FileInfo*)malloc(sizeof(FileInfo));
    if (!new_file) {
        perror("Memory allocation failed");
        return NULL;
    }
    
    // Initialize the new entry
    strncpy(new_file->filename, filename, sizeof(new_file->filename)-1);
    new_file->filename[sizeof(new_file->filename)-1] = '\0';
    new_file->fileSize = fileSize;
    strncpy(new_file->fullFileHash, hash, sizeof(new_file->fullFileHash)-1);
    new_file->fullFileHash[sizeof(new_file->fullFileHash)-1] = '\0';
    new_file->numberOfChunks = numberOfChunks;
    new_file->chunks = NULL;
    new_file->next = NULL;
    
    // Add to the linked list
    if (head == NULL) {
        head = new_file;
    } else {
        current = head;
        while (current->next != NULL) {
            current = current->next;
        }
        current->next = new_file;
    }
    printf("Added new file: %s\n", filename);
    return new_file;
}

// Function to display all registered files with their chunks and clients
void display_all_files() {
    FileInfo *current_file = head;
    
    if (current_file == NULL) {
        printf("No files registered yet.\n");
        return;
    }
    
    printf("\n===== Registered Files =====\n");
    int file_count = 0;
    while (current_file != NULL) {
        printf("\n[File %d]\n", ++file_count);
        printf("Filename: %s\n", current_file->filename);
        printf("Size: %zu bytes\n", current_file->fileSize);
        printf("Hash: %s\n", current_file->fullFileHash);
        printf("Number of chunks: %d\n", current_file->numberOfChunks);
        
        ChunkInfo *current_chunk = current_file->chunks;
        if (current_chunk == NULL) {
            printf("  No chunks registered for this file.\n");
        } else {
            printf("  Chunks:\n");
            while (current_chunk != NULL) {
                printf("    Chunk %d - Hash: %s\n", 
                       current_chunk->chunk_index, 
                       current_chunk->chunk_hash);
                
                ClientInfo *current_client = current_chunk->clients;
                if (current_client == NULL) {
                    printf("      No clients have this chunk.\n");
                } else {
                    printf("      Available from clients:\n");
                    while (current_client != NULL) {
                        printf("        %s:%d (last seen: %ld)\n", 
                               current_client->ip, 
                               current_client->port,
                               current_client->last_seen);
                        current_client = current_client->next;
                    }
                }
                current_chunk = current_chunk->next;
            }
        }
        current_file = current_file->next;
    }
    printf("===========================\n\n");
}

// Function to create a JSON response with all file information
char* create_query_response() {
    cJSON *response = cJSON_CreateObject();
    cJSON_AddStringToObject(response, "requestType", "queryResponse");
    
    cJSON *files_array = cJSON_CreateArray();
    
    FileInfo *current_file = head;
    while (current_file != NULL) {
        cJSON *file_obj = cJSON_CreateObject();
        cJSON_AddStringToObject(file_obj, "filename", current_file->filename);
        cJSON_AddNumberToObject(file_obj, "fileSize", (int)current_file->fileSize);
        cJSON_AddStringToObject(file_obj, "fullFileHash", current_file->fullFileHash);
        cJSON_AddNumberToObject(file_obj, "numberOfChunks", current_file->numberOfChunks);
        
        // Count number of unique peers for this file
        int number_of_peers = 0;
        ClientInfo *counted_clients[MAX_CLIENTS];
        memset(counted_clients, 0, sizeof(counted_clients));
        
        ChunkInfo *temp_chunk = current_file->chunks;
        while (temp_chunk != NULL) {
            ClientInfo *temp_client = temp_chunk->clients;
            while (temp_client != NULL) {
                // Check if already counted
                int already_counted = 0;
                for (int i = 0; i < number_of_peers; i++) {
                    if (counted_clients[i] && 
                        strcmp(counted_clients[i]->ip, temp_client->ip) == 0 && 
                        counted_clients[i]->port == temp_client->port) {
                        already_counted = 1;
                        break;
                    }
                }
                
                if (!already_counted && number_of_peers < MAX_CLIENTS) {
                    counted_clients[number_of_peers++] = temp_client;
                }
                
                temp_client = temp_client->next;
            }
            temp_chunk = temp_chunk->next;
        }
        
        cJSON_AddNumberToObject(file_obj, "numberOfPeers", number_of_peers);
        
        // Add chunk hashes
        cJSON *chunk_hashes = cJSON_CreateArray();
        ChunkInfo *current_chunk = current_file->chunks;
        while (current_chunk != NULL) {
            cJSON *chunk_obj = cJSON_CreateObject();
            cJSON_AddStringToObject(chunk_obj, "chunkName", current_chunk->chunk_hash);
            // Since we don't know chunk sizes, assume they're all equal except possibly the last one
            int chunk_size = CHUNK_SIZE;
            if (current_chunk->chunk_index == current_file->numberOfChunks - 1) {
                int last_chunk_size = current_file->fileSize % CHUNK_SIZE;
                if (last_chunk_size > 0) {
                    chunk_size = last_chunk_size;
                }
            }
            cJSON_AddNumberToObject(chunk_obj, "chunkSize", chunk_size);
            cJSON_AddItemToArray(chunk_hashes, chunk_obj);
            current_chunk = current_chunk->next;
        }
        cJSON_AddItemToObject(file_obj, "chunk_hashes", chunk_hashes);
        
        // Add IPInfo array with unique clients
        cJSON *ipinfo_array = cJSON_CreateArray();
        for (int i = 0; i < number_of_peers; i++) {
            if (counted_clients[i]) {
                cJSON *client_obj = cJSON_CreateObject();
                cJSON_AddStringToObject(client_obj, "IP", counted_clients[i]->ip);
                cJSON_AddNumberToObject(client_obj, "Port", counted_clients[i]->port);
                cJSON_AddItemToArray(ipinfo_array, client_obj);
            }
        }
        cJSON_AddItemToObject(file_obj, "IPInfo", ipinfo_array);
        
        cJSON_AddItemToArray(files_array, file_obj);
        current_file = current_file->next;
    }
    
    cJSON_AddItemToObject(response, "files", files_array);
    
    char *json_str = cJSON_Print(response);
    printf("Sending JSON response: %s\n", json_str);
    
    cJSON_Delete(response);
    
    return json_str;
}

// Function to process received JSON message
void process_message(const char *json_str, struct sockaddr_in *client_addr, int sockfd) {
    printf("Received message: %s\n", json_str);
    
    cJSON *json = cJSON_Parse(json_str);
    if (json == NULL) {
        const char *error_ptr = cJSON_GetErrorPtr();
        if (error_ptr != NULL) {
            fprintf(stderr, "Error parsing JSON: %s\n", error_ptr);
        }
        return;
    }

    // Get the request type
    cJSON *requestType = cJSON_GetObjectItem(json, "requestType");
    
    if (requestType && requestType->valuestring) {
        char client_ip[NET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr->sin_addr, client_ip, sizeof(client_ip));
        int client_port = ntohs(client_addr->sin_port);
        
        // Handle query request
        if (strcmp(requestType->valuestring, "query") == 0) {
            printf("Received query request from %s:%d\n", client_ip, client_port);
            
            // Create and send response
            char *response = create_query_response();
            size_t response_len = strlen(response);
            
            if (response_len > BUFFER_SIZE) {
                printf("Warning: Response size (%zu bytes) exceeds buffer size. Truncating.\n", 
                       response_len);
                response_len = BUFFER_SIZE - 1;
            }
            
            if (sendto(sockfd, response, response_len, 0, 
                      (struct sockaddr*)client_addr, sizeof(*client_addr)) < 0) {
                perror("Response send failed");
            } else {
                printf("Response sent to %s:%d (%zu bytes)\n", 
                       client_ip, client_port, response_len);
            }
            free(response);
        }
        // Handle file upload (changed from "announce" to "upload")
        else if (strcmp(requestType->valuestring, "upload") == 0) {
            cJSON *filename = cJSON_GetObjectItem(json, "filename");
            cJSON *fileSize = cJSON_GetObjectItem(json, "fileSize");
            cJSON *fullFileHash = cJSON_GetObjectItem(json, "fullFileHash");
            cJSON *numberOfChunks = cJSON_GetObjectItem(json, "numberOfChunks");
            cJSON *service_port = cJSON_GetObjectItem(json, "Port");  // This is the port for client-to-client communication
            cJSON *chunk_hashes = cJSON_GetObjectItem(json, "chunk_hashes");
            
            if (!service_port) {
                // Try to get from IPInfo if present
                cJSON *ipInfo = cJSON_GetObjectItem(json, "IPInfo");
                if (ipInfo && cJSON_IsArray(ipInfo) && cJSON_GetArraySize(ipInfo) > 0) {
                    cJSON *ipInfo_item = cJSON_GetArrayItem(ipInfo, 0);
                    if (ipInfo_item) {
                        service_port = cJSON_GetObjectItem(ipInfo_item, "Port");
                    }
                }
                
                // If still not found, use client_port
                if (!service_port) {
                    service_port = cJSON_CreateNumber(client_port);
                }
            }
            
            if (filename && filename->valuestring && 
                fileSize && 
                fullFileHash && fullFileHash->valuestring &&
                numberOfChunks &&
                chunk_hashes && cJSON_IsArray(chunk_hashes)) {
                
                printf("Received file upload: %s from %s:%d (service port %d)\n", 
                       filename->valuestring, client_ip, client_port, 
                       service_port ? service_port->valueint : client_port);
                
                // Add or update file in our database
                FileInfo *file = add_or_update_file(
                    filename->valuestring, 
                    fileSize->valueint, 
                    fullFileHash->valuestring,
                    numberOfChunks->valueint
                );
                
                if (file) {
                    // Add chunks
                    int num_chunks = cJSON_GetArraySize(chunk_hashes);
                    for (int i = 0; i < num_chunks; i++) {
                        cJSON *chunk = cJSON_GetArrayItem(chunk_hashes, i);
                        if (chunk && cJSON_IsObject(chunk)) {
                            cJSON *chunkName = cJSON_GetObjectItem(chunk, "chunkName");
                            
                            if (chunkName && chunkName->valuestring) {
                                ChunkInfo *chunk_info = add_chunk_to_file(file, i, chunkName->valuestring);
                                if (chunk_info) {
                                    // Add client to this chunk's client list
                                    add_client_to_chunk(chunk_info, client_ip, 
                                                       service_port ? service_port->valueint : client_port);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    
    cJSON_Delete(json);
}

// Function to free memory
void free_memory() {
    FileInfo *current_file = head;
    while (current_file != NULL) {
        ChunkInfo *current_chunk = current_file->chunks;
        while (current_chunk != NULL) {
            ClientInfo *current_client = current_chunk->clients;
            while (current_client != NULL) {
                ClientInfo *temp_client = current_client;
                current_client = current_client->next;
                free(temp_client);
            }
            ChunkInfo *temp_chunk = current_chunk;
            current_chunk = current_chunk->next;
            free(temp_chunk);
        }
        FileInfo *temp_file = current_file;
        current_file = current_file->next;
        free(temp_file);
    }
    head = NULL;
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <port_number>\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Error: Port number must be between 1 and 65535\n");
        exit(EXIT_FAILURE);
    }

    int sockfd;
    struct sockaddr_in server_addr, client_addr;
    struct ip_mreq mreq;
    char buffer[BUFFER_SIZE];
    char command[256];
    fd_set readfds;
    
    // Create UDP socket
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("Socket creation failed");
        exit(EXIT_FAILURE);
    }
    
    // Enable SO_REUSEADDR
    int reuse = 1;
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        perror("Setting SO_REUSEADDR failed");
        exit(EXIT_FAILURE);
    }
    
    // Configure server address
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    server_addr.sin_port = htons(port);
    
    // Bind socket
    if (bind(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("Bind failed");
        exit(EXIT_FAILURE);
    }
    
    // Join multicast group
    mreq.imr_multiaddr.s_addr = inet_addr(MULTICAST_GROUP);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(sockfd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        perror("Joining multicast group failed");
        exit(EXIT_FAILURE);
    }
    
    printf("Distributed File Information Server is running...\n");
    printf("Listening on %s:%d\n", MULTICAST_GROUP, port);
    printf("Commands: 'list' to show all files, 'quit' to exit\n\n");
    
    int maxfd = sockfd > STDIN_FILENO ? sockfd : STDIN_FILENO;
    
    while (1) {
        FD_ZERO(&readfds);
        FD_SET(sockfd, &readfds);
        FD_SET(STDIN_FILENO, &readfds);
        
        // Wait for activity on either socket or stdin
        if (select(maxfd + 1, &readfds, NULL, NULL, NULL) < 0) {
            perror("Select failed");
            break;
        }
        
        // Check for messages from clients
        if (FD_ISSET(sockfd, &readfds)) {
            socklen_t client_len = sizeof(client_addr);
            ssize_t recv_len = recvfrom(sockfd, buffer, BUFFER_SIZE - 1, 0,
                                      (struct sockaddr *)&client_addr, &client_len);
            
            if (recv_len < 0) {
                perror("Message reception failed");
                continue;
            }
            
            // Ensure null termination
            buffer[recv_len] = '\0';
            printf("Received %zd bytes from %s:%d\n", 
                   recv_len, 
                   inet_ntoa(client_addr.sin_addr), 
                   ntohs(client_addr.sin_port));
                   
            process_message(buffer, &client_addr, sockfd);
        }
        
        // Check for console commands
        if (FD_ISSET(STDIN_FILENO, &readfds)) {
            if (fgets(command, sizeof(command), stdin) == NULL) {
                continue;
            }
            
            // Remove trailing newline
            command[strcspn(command, "\n")] = 0;
            
            if (strcmp(command, "list") == 0) {
                display_all_files();
            } else if (strcmp(command, "quit") == 0 || strcmp(command, "exit") == 0) {
                printf("Shutting down server...\n");
                break;
            } else {
                printf("Unknown command. Available commands: list, quit\n");
            }
        }
    }
    
    // Free memory and close socket before exiting
    free_memory();
    close(sockfd);
    return 0;
} 