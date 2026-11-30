.PHONY: all clean

CC = gcc
CFLAGS = -Wall -Wextra -g

all : tdb target/testprog
	
target/testprog : target/testprog.c
	$(CC) $(CFLAGS) -o target/testprog target/testprog.c 

tdb : src/tdb.c
	$(CC) $(CFLAGS) -o tdb src/tdb.c 

clean :
	rm -f tdb *.o target/testprog
