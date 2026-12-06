"""Fork reproduction: query, wait to be attached, fork, and query from both sides.

Prints one line per query: who, pid, milliseconds. A cached query takes ~1 ms;
the same query from MySQL takes over a second.
"""
import os
import sys
import time

import MySQLdb

Q = ("SELECT `shop_breed`.`id`, `shop_breed`.`slug`, `shop_breed`.`name`, `shop_breed`.`origin`, "
     "`shop_breed`.`purpose`, `shop_breed`.`description`, `shop_breed`.`base_price`, `shop_breed`.`color`, "
     "COUNT(DISTINCT `shop_goat`.`id`) AS `goats_n`, COUNT(DISTINCT `shop_review`.`id`) AS `reviews_n`, "
     "AVG(`shop_review`.`rating`) AS `rating`, MAX(`shop_goat`.`price`) AS `top_price` "
     "FROM `shop_breed` INNER JOIN `shop_review` ON (`shop_breed`.`id` = `shop_review`.`breed_id`) "
     "LEFT OUTER JOIN `shop_goat` ON (`shop_breed`.`id` = `shop_goat`.`breed_id`) "
     "WHERE (`shop_breed`.`purpose` = 'dairy' AND `shop_review`.`created` >= '2025-12-01 00:00:00') "
     "GROUP BY `shop_breed`.`id` ORDER BY 11 DESC")


def connect():
    return MySQLdb.connect(host=os.environ.get("DB_HOST", "mysql-mysql-proxy"), user="user",
                           passwd=os.environ["DB_PASSWORD"], db="shop", ssl_mode="REQUIRED",
                           autocommit=True)


def run(who, cur):
    t = time.time()
    cur.execute(Q)
    cur.fetchall()
    print("%-6s pid %d  %8.1f ms" % (who, os.getpid(), (time.time() - t) * 1000), flush=True)


def main():
    before = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    after = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    print("ready pid %d" % os.getpid(), flush=True)
    cur = connect().cursor()
    for _ in range(before):
        run("before", cur)
        time.sleep(1)
    pid = os.fork()
    if pid == 0:
        # The inherited connection stays referenced: closing it would end the parent's session.
        print("child  pid %d  forked" % os.getpid(), flush=True)
        own = connect().cursor()
        print("child  pid %d  connected" % os.getpid(), flush=True)
        for _ in range(after):
            run("child", own)
            time.sleep(1)
        os._exit(0)
    for _ in range(after):
        run("parent", cur)
        time.sleep(1)
    os.waitpid(pid, 0)


if __name__ == "__main__":
    main()
