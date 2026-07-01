import hashlib
import base64
import os
import pyaes
from my_prime import MyPrime


def derive_aes_key(shared_secret: int) -> bytes:
    """
    从共享密钥派生出AES加密密钥

    Diffie-Hellman生成的共享密钥是一个很大的整数，但AES加密需要一个
    固定长度（32字节）的密钥。我们使用SHA-256哈希函数将任意长度的
    输入转换为固定长度的32字节输出。
    
    参数:
        shared_secret: DH算法生成的共享秘密（一个大整数）
    
    返回:
        32字节的AES-256密钥
    """
    # 步骤1：将整数转换为字符串
    # 步骤2：编码为UTF-8字节
    # 步骤3：使用SHA-256哈希算法生成32字节的摘要
    # 步骤4：返回原始字节（不是十六进制字符串）
    return hashlib.sha256(str(shared_secret).encode()).digest()


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """
    PKCS#7填充算法
    - 如果需要填充n个字节，就添加n个值为n的字节
    
    参数:
        data: 待填充的原始数据
        block_size: 分组大小（AES默认16字节）
    
    返回:
        填充后的数据（长度是block_size的整数倍）
    """
    # 计算需要填充的字节数
    pad_len = block_size - (len(data) % block_size)
    # 在原数据后面添加填充字节
    # bytes([pad_len] * pad_len) 创建 pad_len 个值都为 pad_len 的字节
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes) -> bytes:
    """
    移除PKCS#7填充

    参数:
        data: 填充后的数据
    
    返回:
        移除填充后的原始数据
    """
    # 获取最后一个字节的值（即填充长度）
    pad_len = data[-1]
    
    # 验证填充是否合法
    # 填充长度不能大于16（AES分组大小），也不能为0
    if pad_len > 16 or pad_len == 0:
        raise ValueError("Invalid padding")
    
    # 返回去掉填充字节后的数据
    # data[:-pad_len] 表示从开头到倒数第pad_len个字节
    return data[:-pad_len]


def aes_encrypt(key: bytes, plaintext: str) -> str:
    """
    使用AES-256-CBC模式加密明文

    特点：
    1. 需要一个随机初始化向量IV（16字节）
    2. 每个明文块在加密前会与前一个密文块进行异或运算
    3. 第一个块与IV进行异或
    4. 这样可以保证相同明文每次加密产生不同密文
    
    加密流程：
    1. 生成随机IV
    2. 对明文进行PKCS#7填充
    3. 逐块加密（每块16字节）
    4. 将IV和密文拼接，然后Base64编码
    
    参数:
        key: 32字节的AES-256密钥
        plaintext: 要加密的明文字符串
    
    返回:
        Base64编码的密文（包含IV在前16字节）
    """
    # 步骤1：生成随机的初始化向量IV（16字节）
    # IV不需要保密，但必须是随机的，每次加密都要不同
    iv = os.urandom(16)
    
    # 步骤2：创建AES-CBC加密对象
    aes = pyaes.AESModeOfOperationCBC(key, iv=iv)
    
    # 步骤3：对明文进行填充，使其长度为16的倍数
    padded = _pkcs7_pad(plaintext.encode('utf-8'))
    
    # 步骤4：逐块加密（AES每次处理16字节）
    ciphertext = b''
    for i in range(0, len(padded), 16):
        # 每次加密一个16字节的块
        ciphertext += aes.encrypt(padded[i:i+16])
    
    # 步骤5：将IV和密文拼接在一起
    # 解密时需要先提取IV，所以把IV放在最前面
    # 然后进行Base64编码，方便传输和存储
    return base64.b64encode(iv + ciphertext).decode()


def aes_decrypt(key: bytes, ciphertext_b64: str) -> str:
    """
    使用AES-256-CBC模式解密密文
    
    解密流程（与加密相反）：
    1. Base64解码
    2. 提取IV（前16字节）和密文
    3. 逐块解密
    4. 移除PKCS#7填充
    5. 返回明文
    
    参数:
        key: 32字节的AES-256密钥（必须与加密时相同）
        ciphertext_b64: Base64编码的密文字符串
    
    返回:
        解密后的明文字符串
    
    异常:
        ValueError: 如果填充无效（可能是密钥错误或密文被篡改）
    
    示例:
        aes_decrypt(key, "U2FsdGVkX1...==")
        返回 "Hello World"
    """
    # 步骤1：Base64解码，还原成原始字节
    raw = base64.b64decode(ciphertext_b64)
    
    # 步骤2：提取IV和密文
    # 前16字节是IV，剩下的是密文
    iv = raw[:16]      # 从开头取16字节作为IV
    ciphertext = raw[16:]  # 从第17字节开始是密文
    
    # 步骤3：创建AES-CBC解密对象（使用相同的key和iv）
    aes = pyaes.AESModeOfOperationCBC(key, iv=iv)
    
    # 步骤4：逐块解密（与加密类似）
    padded = b''
    for i in range(0, len(ciphertext), 16):
        # 每次解密一个16字节的块
        padded += aes.decrypt(ciphertext[i:i+16])
    
    # 步骤5：移除填充，得到原始明文
    # 然后解码为UTF-8字符串
    return _pkcs7_unpad(padded).decode('utf-8')


class DHSession:
    """
    Diffie-Hellman密钥交换会话类
    ====================================
    DH是一种允许两方在不安全的信道上安全地建立共享密钥的协议。
    1. 公开参数（可以被窃听）：
       - p: 一个大素数
       - g: p的一个原根（生成元）
    
    2. 客户端的操作：
       - 生成私钥 a（保密）
       - 计算公钥 A = g^a mod p
       - 将A发送给服务器
    
    3. 服务器的操作：
       - 生成私钥 b（保密）
       - 计算公钥 B = g^b mod p
       - 将B发送给客户端
    
    4. 计算共享密钥：
       - 客户端: s = B^a mod p = (g^b)^a mod p = g^(ab) mod p
       - 服务器:   s = A^b mod p = (g^a)^b mod p = g^(ab) mod p
       - 双方得到相同的共享密钥s！
    
    5. 安全性：
       - 即使攻击者知道p、g、A、B，也无法计算出s
       - 这基于离散对数问题的困难性
    
    本类的功能：
    - 管理一方的DH会话状态
    - 生成密钥对
    - 计算共享密钥
    - 派生AES密钥用于后续加密通信
    """

    def __init__(self, name: str = ""):
        """
        初始化DH会话
        
        参数:
            name: 会话名称（如"Alice"或"Bob"，用于标识）
        
        属性说明:
            p: 大素数（公开参数）
            g: 原根（公开参数）
            private_key: 私钥（必须保密！）
            public_key: 公钥（可以公开）
            shared_secret: 共享密钥（协商后得到）
            aes_key: 从共享密钥派生的AES密钥
            prime_helper: 素数工具对象，用于生成素数和原根
        """
        self.name = name
        self.p: int | None = None           # 大素数
        self.g: int | None = None           # 原根
        self.private_key: int | None = None # 私钥（保密）
        self.public_key: int | None = None  # 公钥
        self.shared_secret: int | None = None  # 共享密钥
        self.aes_key: bytes | None = None   # AES密钥
        self.prime_helper = MyPrime()       # 素数工具

    def generate_private_key(self, decimal_digits: int = 50) -> int:
        """
        生成随机的私钥
        """
        from utils import get_random
        # 在范围内随机选择一个整数作为私钥
        self.private_key = get_random(decimal_digits)
        return self.private_key

    def set_private_key(self, key: int):
        """
        手动设置私钥
        
        参数:
            key: 指定的私钥值
        """
        self.private_key = key

    def compute_public_key(self) -> int:
        """
        计算公钥：A = g^private_key mod p
        """
        # 检查必要的参数是否都已设置
        if self.g is None or self.p is None or self.private_key is None:
            raise ValueError("g, p, and private_key must be set")
        
        from utils import quick_pow
        # 使用快速幂算法计算 g^private_key mod p
        self.public_key = quick_pow(self.g, self.private_key, self.p)
        return self.public_key

    def compute_shared_secret(self, peer_public_key: int) -> int:
        """
        计算共享密钥：shared_secret = peer_public_key^private_key mod p
        """
        # 检查必要的参数是否已设置
        if self.private_key is None or self.p is None:
            raise ValueError("private_key and p must be set")
        
        from utils import quick_pow
        # 计算共享密钥：对方公钥的己方私钥次方 模 p
        self.shared_secret = quick_pow(peer_public_key, self.private_key, self.p)
        
        # 从共享密钥派生出AES密钥，用于后续的对称加密
        self.aes_key = derive_aes_key(self.shared_secret)
        
        return self.shared_secret
