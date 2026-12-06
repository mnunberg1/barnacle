-- Broad aggregation queries over the sbtest tables: grouping, joins,
-- leaderboards and statistics that each read a whole table. Every thread runs
-- them at random, one per event. The statements are fixed, except sb-part's
-- partition (one of 10) and sb-band-top's band (one of 8), so Barnacle keeps
-- at most 25 cache entries for them.
--
-- prepare and cleanup come from oltp_common: --tables, --table_size.

require("oltp_common")

local QUERIES = {
    "SELECT k DIV 50000 AS band, COUNT(*) AS n, AVG(LENGTH(pad)) AS pad_len FROM sbtest1 GROUP BY band ORDER BY band",
    "SELECT a.k DIV 50000 AS band, COUNT(*) AS n, SUM(b.k) AS total FROM sbtest1 a JOIN sbtest3 b ON b.id = a.k GROUP BY band ORDER BY band",
    "SELECT COUNT(DISTINCT k) AS distinct_k FROM sbtest4",
    "SELECT a.id DIV 100000 AS part, MAX(a.k) AS max_k, MIN(b.k) AS min_k FROM sbtest2 a JOIN sbtest4 b ON b.id = a.id GROUP BY part ORDER BY part",
    "SELECT COUNT(*) AS n, AVG(k) AS avg_k, STDDEV(k) AS sd_k, MIN(k) AS min_k, MAX(k) AS max_k FROM sbtest3",
    "SELECT LEFT(c, 1) AS digit, COUNT(*) AS n, AVG(k) AS avg_k FROM sbtest4 GROUP BY digit ORDER BY digit",
    "SELECT a.k DIV 100000 AS band, COUNT(DISTINCT a.k) AS keys_n, AVG(b.k) AS avg_peer FROM sbtest2 a JOIN sbtest1 b ON b.id = a.id GROUP BY band ORDER BY band",
}

-- sb-part: one of 10 partitions of sbtest3
local PART = "SELECT COUNT(*) AS n, AVG(k) AS avg_k, MAX(c) AS max_c FROM sbtest3 WHERE id DIV 100000 = %d"

-- sb-band-top: the top 10 of one of 8 bands of k in sbtest2
local BAND = "SELECT id, k FROM sbtest2 WHERE k DIV 100000 = %d ORDER BY k DESC, id LIMIT 10"

function thread_init()
    drv = sysbench.sql.driver()
    con = drv:connect()
end

function thread_done()
    con:disconnect()
end

function event()
    local i = math.random(#QUERIES + 2)
    if i == #QUERIES + 1 then
        con:query(string.format(PART, math.random(0, 9)))
    elseif i == #QUERIES + 2 then
        con:query(string.format(BAND, math.random(1, 8)))
    else
        con:query(QUERIES[i])
    end
end
