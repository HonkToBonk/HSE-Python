import requests

# ============================================================
# ЗАДАНИЕ 1: JSONPlaceholder --- первые 5 постов
# ============================================================
def task1_posts():
    print("=" * 50)
    print("ЗАДАНИЕ 1: Получение данных из JSONPlaceholder")
    print("=" * 50)

    url = "https://jsonplaceholder.typicode.com/posts"
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        posts = response.json()

        for i, post in enumerate(posts[:5], start=1):
            print(f"--- Пост {i} ---")
            print(f"Заголовок: {post['title']}")
            print(f"Тело: {post['body']}")
            print()
    except requests.exceptions.RequestException as e:
        print(f"Ошибка запроса: {e}")


# ============================================================
# ЗАДАНИЕ 2: OpenWeather --- погода по городу
# ============================================================
API_KEY = "b38ac85523808ac26ecc26269fd0d702"  # одноразовый API ключ не жалко, еще ради него Secret в репозитории настраивать...
BASE_URL = "https://api.openweathermap.org/data/2.5/weather"


def task2_weather(city: str):
    print("=" * 50)
    print("ЗАДАНИЕ 2: Погода через OpenWeather API")
    print("=" * 50)

    params = {
        "q": city,
        "appid": API_KEY,
        "units": "metric",
        "lang": "ru",
    }

    try:
        response = requests.get(BASE_URL, params=params, timeout=10)
        response.raise_for_status()
        data = response.json()

        temp = data["main"]["temp"]
        description = data["weather"][0]["description"]

        print(f"Город: {city}")
        print(f"Температура: {temp}°C")
        print(f"Погода: {description}")
    except requests.exceptions.HTTPError as e:
        if response.status_code == 404:
            print("Город не найден. Проверьте название.")
        elif response.status_code == 401:
            print("Неверный API-ключ. Проверьте ключ OpenWeather.")
        else:
            print(f"HTTP ошибка: {e}")
    except requests.exceptions.RequestException as e:
        print(f"Ошибка запроса: {e}")


# ============================================================
# ТОЧКА ВХОДА --- оба задания подряд
# ============================================================
def main():
    task1_posts()

    city = input("Введите название города для задания 2: ").strip()
    if city:
        task2_weather(city)
    else:
        print("Город не введён --- задание 2 пропущено.")


if __name__ == "__main__":
    main()