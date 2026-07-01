import random
from utils import get_random, get_mini_prime, quick_pow


class MyPrime:
    """
    素数工具类
    提供素数生成、判断和原根查找等功能
    主要用于Diffie-Hellman密钥交换算法
    """
    
    def __init__(self):
        """初始化时预先生成100以内的小素数列表，用于快速筛选"""
        self.mini_primes = get_mini_prime(100)

    def is_prime(self, n: int, k: int = 5) -> bool:
        """
        判断一个数是否为素数
        
        使用两种方法结合：
        1. 试除法：先用小素数快速排除合数
        2. Miller-Rabin算法：概率性素数测试，k次测试提高准确性
        
        参数:
            n: 待判断的整数
            k: Miller-Rabin测试的轮数（默认5轮，越多越准确但越慢）
        
        返回:
            True表示可能是素数，False表示一定是合数
        """
        # 小于2的数不是素数
        if n < 2:
            return False
        # 2和3是素数
        if n in (2, 3):
            return True
        # 偶数一定不是素数（除了2）
        if n % 2 == 0:
            return False

        # 第一步：试除法 - 用小素数表快速检查
        # 如果n能被小素数整除，那它一定是合数
        for p in self.mini_primes:
            # 如果小素数已经大于等于n，说明n本身就是素数
            if p >= n:
                return True
            # 如果能整除，说明是合数
            if n % p == 0:
                return False

        # 第二步：Miller-Rabin素性测试
        # 原理：将 n-1 分解成 d * 2^s 的形式（d是奇数）
        # 例如：n-1 = 12 = 3 * 2^2，则 d=3, s=2
        d = n - 1
        s = 0
        while d % 2 == 0:
            d //= 2  # 不断除以2
            s += 1   # 记录除以2的次数

        # 进行k轮Miller-Rabin测试
        for _ in range(k):
            # 随机选择一个底数 a（范围：2 到 n-2）
            a = random.randrange(2, n - 1)
            
            # 计算 x = a^d mod n（快速幂取模）
            x = quick_pow(a, d, n)
            
            # 如果 x ≡ 1 (mod n) 或 x ≡ n-1 (mod n)，这一轮通过
            if x == 1 or x == n - 1:
                continue
            
            # 否则，继续平方 s-1 次
            for _ in range(s - 1):
                x = quick_pow(x, 2, n)  # x = x^2 mod n
                if x == n - 1:
                    break  # 如果某次平方方后等于 n-1，这一轮通过
            else:
                # 如果循环结束都没有找到 n-1，说明n一定是合数
                return False
        
        # 所有测试都通过，n很可能是素数（错误概率 < 1/4^k）
        return True

    def get_prime(self, decimal_digits: int = 10) -> int:
        """
        生成一个指定十进制位数的随机素数
        
        参数:
            decimal_digits: 素数的十进制位数（默认10位）
        
        返回:
            一个指定位数的素数
        
        示例:
            decimal_digits=3 可能返回 997（3位素数）
            decimal_digits=10 可能返回 8765432111（10位素数）
        """
        while True:
            # 生成一个随机的指定位数的整数
            n = get_random(decimal_digits)
            # 判断是否为素数，如果是就返回
            if self.is_prime(n):
                return n
            # 如果不是素数，继续循环生成新的随机数

    def _factorize(self, n: int) -> list[int]:
        """
        对整数n进行质因数分解，返回所有不同的质因子
        
        参数:
            n: 待分解的正整数
        
        返回:
            包含所有不同质因子的列表
        
        示例:
            n=12=2^2*3，返回 [2, 3]
            n=60=2^2*3*5，返回 [2, 3, 5]
        """
        factors = []  # 存储质因子的列表
        tmp = n       # 临时变量，避免修改原值
        
        # 用小素数表进行试除
        for p in self.mini_primes:
            # 如果 p*p > tmp，说明tmp已经是素数或1
            if p * p > tmp:
                break
            # 如果tmp能被p整除，p就是一个质因子
            if tmp % p == 0:
                factors.append(p)
                # 除去所有的p因子
                while tmp % p == 0:
                    tmp //= p
        
        # 如果除完后tmp还大于1，说明tmp本身也是一个质因子
        if tmp > 1:
            factors.append(tmp)
        
        return factors

    def get_primitive_root(self, p: int) -> int:
        """
        找到素数p的最大原根
        
        什么是原根？
        如果g是素数p的原根，那么 g^1, g^2, ..., g^(p-1) 模p的结果
        会生成 1, 2, ..., p-1 的所有排列（每个数恰好出现一次）
        
        如何判断g是原根？
        对于p-1的每个质因子q，都要满足：g^((p-1)/q) ≢ 1 (mod p)
        
        参数:
            p: 素数
        
        返回:
            p的最大原根
        
        应用:
            在Diffie-Hellman密钥交换中，原根用作生成元g
        """
        # 第一步：分解p-1，得到所有质因子
        factors = self._factorize(p - 1)
        
        # 第二步：从大到小搜索原根（找最大的）
        for g in range(p - 1, 1, -1):
            ok = True  # 假设g是原根
            
            # 第三步：验证g是否满足原根的条件
            for q in factors:
                # 计算 g^((p-1)/q) mod p
                if quick_pow(g, (p - 1) // q, p) == 1:
                    # 如果等于1，说明g不是原根
                    ok = False
                    break
            
            # 如果所有质因子都满足条件，g就是原根
            if ok:
                return g
        
        # 理论上不会到这里，至少2是原根
        return 2
