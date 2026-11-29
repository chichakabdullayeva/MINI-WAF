NAME = mini_waf
CC = gcc
CFLAGS = -Wall -Wextra -Werror -pedantic -std=gnu99 -O2 -pthread -D_GNU_SOURCE -Iinclude -MMD -MP
LDFLAGS = -pthread

SRC = $(wildcard src/*.c)
OBJ = $(SRC:src/%.c=obj/%.o)

all: $(NAME)

$(NAME): $(OBJ)
	$(CC) $(OBJ) -o $@ $(LDFLAGS)

obj/%.o: src/%.c | obj
	$(CC) $(CFLAGS) -c $< -o $@

obj:
	mkdir -p obj

clean:
	rm -rf obj

fclean: clean
	rm -f $(NAME) waf_alerts.log

re: fclean all

test: all
	bash tests/run_tests.sh

valgrind: all
	bash tests/run_tests.sh valgrind

-include $(OBJ:.o=.d)

.PHONY: all clean fclean re test valgrind
