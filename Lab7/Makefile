CC = gcc
CFLAGS = -Wall -g
LDFLAGS = -lcjson -lssl -lcrypto -pthread

all: server7 client7

server7: server7.c
	$(CC) $(CFLAGS) -o server7 server7.c $(LDFLAGS)

client7: client7.c
	$(CC) $(CFLAGS) -o client7 client7.c $(LDFLAGS)

clean:
	rm -f server7 client7